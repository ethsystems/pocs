//! Demo traces of the eez-member zone, three storylines. Each test runs its storyline on anvil and
//! checks the trace it records; `--features trace` also writes it (see `trace::Tracer::finish`).
//! With the feature, the statements are proved and the chain verifies Groth16 seals, or with
//! `RISC0_DEV_MODE=1` they run as dev-mode receipts under the mock verifier; without it, they
//! run natively. Needs `forge` and `anvil`.
mod trace;

use host::{
    Error,
    chain::Verifier,
    prove::Mode,
    roles::{
        self,
        BatchPost,
        Grant,
        Output,
        RuleLeg,
    },
    scenario::{
        self,
        SWAP,
        Scenario,
    },
    zone,
};
use serde_json::json;
use std::sync::{
    Mutex,
    PoisonError,
};
use trace::{
    Cells,
    Spec,
    Tracer,
    leg_json,
    n,
};
use trace_recorder::Level::{
    self,
    Hidden,
    Inferable,
    KeyGated,
    Visible,
};
use zone_core::{
    Invalid,
    model::{
        ciphertext,
        leg::Terms,
    },
    statement::leg::witness::LegWitness,
};

const DAY: u64 = 86_400;

fn on_large_stack(test: impl FnOnce() + Send + 'static) {
    let thread = std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(test)
        .expect("test thread");
    if let Err(panic) = thread.join() {
        std::panic::resume_unwind(panic);
    }
}

/// `forge script --broadcast` writes `contracts/broadcast`, so deployments run one at a time.
static FORGE: Mutex<()> = Mutex::new(());

fn mode() -> (Mode, Verifier) {
    match (cfg!(feature = "trace"), trace::real()) {
        (false, _) => (Mode::Native, Verifier::Mock),
        (true, false) => (Mode::Prove, Verifier::Mock),
        (true, true) => (Mode::Prove, Verifier::Groth16),
    }
}

fn deployed() -> Scenario {
    let _forge = FORGE.lock().unwrap_or_else(PoisonError::into_inner);
    Scenario::deploy(mode().0, mode().1).expect("deployment")
}

// ---------------------------------------------------------------------------------------
// Cells
// ---------------------------------------------------------------------------------------

const MONEY: [&str; 4] = ["sender", "recipient", "amount", "asset"];
const DEAL: [&str; 5] = ["sender", "recipient", "amount", "asset", "terms"];
const BATCH_SEES: &str = "the new zone state, its proof and the batch time";
const ON_ETHEREUM: &str = "Ethereum sees a new zone root and a proof. Legs carry only nullifiers, commitments and ciphertexts.";
const UNDER_GRANT: &str = "Only under a grant on this bank and day, which a second committee party must approve.";

fn registry() -> Cells {
    Cells::new()
        .set(
            "public",
            "policy_state",
            Hidden,
            "Ethereum sees a new zone root and a proof, without the registry entries.",
        )
        .set(
            "sequencer",
            "policy_state",
            Visible,
            "The sequencer applies every registry update.",
        )
        .set(
            "counterparty",
            "policy_state",
            Visible,
            "Every member sees each registry update.",
        )
        .set(
            "agent",
            "policy_state",
            Visible,
            "Every asset agent sees each registry update.",
        )
        .set(
            "regulator",
            "policy_state",
            Visible,
            "Every committee party sees each registry update.",
        )
}

/// A confidential deal between two banks, or an asset agent's issue.
fn deal(agent_sees_terms: Option<&str>) -> Cells {
    let c = Cells::new()
        .row("public", &DEAL, Hidden, ON_ETHEREUM)
        .set("public", "linkage", Hidden, "Nothing on Ethereum ties the batch to a bank.")
        .set("sequencer", "sender", Inferable, "The bank sends its legs to the sequencer directly, so the sequencer learns who sent the deal.")
        .row("sequencer", &["recipient", "amount", "asset", "terms"], Hidden, "Legs carry only nullifiers, commitments and ciphertexts.")
        .set("sequencer", "linkage", Inferable, "It can count the deals each bank sends.")
        .row("counterparty", &DEAL, Visible, "Both sides agreed the deal and sign the same terms.")
        .set("counterparty", "linkage", Hidden, "It sees this deal only.")
        .row("agent", &["recipient", "amount"], KeyGated, "It opens every note of its own asset.")
        .set("agent", "asset", KeyGated, "It opens notes of its own asset only.")
        .set("agent", "sender", Inferable, "The payer's change note shows who paid.")
        .set("agent", "linkage", KeyGated, "It sees when each note of its asset is spent.")
        .row("regulator", &DEAL, KeyGated, UNDER_GRANT)
        .set("regulator", "linkage", KeyGated, UNDER_GRANT);
    match agent_sees_terms {
        Some(why) => c.set("agent", "terms", Inferable, why),
        None => c.set(
            "agent",
            "terms",
            Hidden,
            "It cannot read the other side of the deal.",
        ),
    }
}

/// A move between Ethereum and the zone: token, amount and address are public.
fn public_move(hidden: &'static str, why_hidden: &str) -> Cells {
    let mut c = Cells::new();
    for obs in ["public", "sequencer", "agent", "regulator"] {
        c = c
            .row(
                obs,
                &MONEY,
                Visible,
                "The token, the amount and the Ethereum address are public.",
            )
            .set(obs, hidden, Hidden, why_hidden)
            .set(
                obs,
                "linkage",
                Inferable,
                "The Ethereum address is the bank's own account.",
            );
    }
    c
}

/// A batch with no deal of its own.
fn empty_batch() -> Cells {
    Cells::new()
        .set(
            "public",
            "policy_state",
            Visible,
            "The new zone root, its proof and the batch time are public.",
        )
        .set(
            "sequencer",
            "policy_state",
            Visible,
            "The sequencer built the batch.",
        )
        .set(
            "counterparty",
            "policy_state",
            Visible,
            "Every member follows each batch.",
        )
        .set(
            "agent",
            "policy_state",
            Visible,
            "Every asset agent follows each batch.",
        )
        .set(
            "regulator",
            "policy_state",
            Visible,
            "Every committee party follows each batch.",
        )
}

/// A committee action on Ethereum.
fn governance() -> Cells {
    let mut c = Cells::new();
    for obs in ["public", "sequencer", "counterparty", "agent", "regulator"] {
        c = c.set(
            obs,
            "policy_state",
            Visible,
            "Each approval and the action are public on Ethereum.",
        );
    }
    c
}

/// A leg that fails its statement at the bank that builds it.
fn refused() -> Cells {
    let mut c = Cells::new();
    for obs in ["public", "sequencer", "agent", "regulator"] {
        c = c.row(
            obs,
            &DEAL,
            Hidden,
            "The leg fails at the bank that builds it, so it never leaves the bank.",
        );
    }
    c.row(
        "counterparty",
        &DEAL,
        Visible,
        "The banks agreed the terms before they proved their legs.",
    )
}

const DEAL_ROLES: [(&str, &str); 4] = [
    ("sequencer", "sequencer"),
    ("regulator", "regulator"),
    ("counterparty", "harbour"),
    ("agent", "gbp_agent"),
];

fn roles(
    counterparty: &'static str,
    agent: &'static str,
) -> Vec<(&'static str, &'static str)> {
    vec![
        ("sequencer", "sequencer"),
        ("regulator", "regulator"),
        ("counterparty", counterparty),
        ("agent", agent),
    ]
}

// ---------------------------------------------------------------------------------------
// Phases, each recorded as one or more steps
// ---------------------------------------------------------------------------------------

fn deploy_step(t: &mut Tracer, zones: &mut [&mut Scenario]) {
    let two = zones.len() == 2;
    let spec = Spec::new(
        "deployer",
        "deploy",
        if two {
            "Each deployer deploys its zone's verifier, proof adapter, policy contract and T-bill token; zone A's deployer deploys EEZ first, and both zones register with it"
        } else {
            "Deployer deploys EEZ, the RISC Zero verifier, the proof adapter, the policy contract and the T-bill token, and registers the zone with EEZ"
        },
    )
    .setup(true)
    .plain(
        if two { "Two zones are set up on one Ethereum" } else { "The zone is set up on Ethereum" },
        if two {
            "Each zone puts its contracts on Ethereum and registers with the same Ethereum Economic Zone (EEZ). Ethereum then accepts a new state of either zone only with a proof that the zone's rules were kept."
        } else {
            "The deployer puts the zone's contracts on Ethereum and registers the zone with the Ethereum Economic Zone (EEZ). Ethereum then accepts a new zone state only with a proof that the zone's rules were kept."
        },
    )
    .label("Deploy")
    .cells(governance())
    .everyone_sees("the contracts, their settings and the empty starting state");
    t.step(zones, spec);
}

fn register(t: &mut Tracer, zones: &mut [&mut Scenario], k: usize) {
    let z = zone_name(k);
    zones[k]
        .register_assets_and_members()
        .expect("assets and members");
    let spec = Spec::new(
        committee(k),
        "onboard",
        format!("{z}Committee signs the GBP, EUR and T-bill asset entries and the enrolments of Northgate and Harbour; the sequencer posts the batch that applies them"),
    )
    .setup(true)
    .plain(
        format!("{z}Two banks and three assets are admitted"),
        "The committee admits Northgate and Harbour as member banks and registers GBP, EUR and a tokenised T-bill, each with its own asset agent. The zone's first batch applies these entries, and Ethereum checks the batch's proof.",
    )
    .roles(&[("sequencer", sequencer(k)), ("regulator", regulator(k))])
    .cells(registry())
    .label("Admit")
    .sees("public", "The public sees the zone move to a new state with a proof. It does not see who was admitted.")
    .sees("sequencer", "The sequencer applies the new entries, so it sees which banks, assets and asset agents were admitted.")
    .sees("counterparty", "Each bank sees which banks, assets and asset agents were admitted.")
    .sees("agent", "Each asset agent sees which banks, assets and asset agents were admitted.")
    .sees("regulator", "The regulator sits on the committee and sees which banks, assets and asset agents were admitted.")
    .blocks(1);
    t.step(zones, spec);
}

fn owners_and_rules(t: &mut Tracer, zones: &mut [&mut Scenario], k: usize) {
    let z = zone_name(k);
    zones[k].list_owners_and_rules().expect("owners and rules");
    let spec = Spec::new(
        agent(k, "gbp_agent"),
        "rules",
        format!("{z}Each bank lists an owner of each asset; each asset agent sets the owners on and turns on the transfer, swap and credit rules; the sequencer posts the batch"),
    )
    .setup(true)
    .plain(
        format!("{z}Banks open accounts and the asset agents turn on the rules"),
        "Each bank opens one account per asset, and each asset agent approves it. The agents also choose the kinds of deal their asset may take part in: transfers, the GBP-for-EUR swap and secured intraday loans.",
    )
    .label("Open accounts")
    .roles(&[("sequencer", sequencer(k)), ("regulator", regulator(k)), ("agent", agent(k, "gbp_agent"))])
    .cells(registry())
    .sees("public", "The public sees the zone move to a new state with a proof. It does not see the accounts or the rules.")
    .sees("sequencer", "The sequencer applies the updates, so it sees each account and the kinds of deal each asset allows.")
    .sees("counterparty", "Each bank sees each account and the kinds of deal each asset allows.")
    .sees("agent", "Each asset agent sees each account and the kinds of deal each asset allows.")
    .sees("regulator", "The regulator sits on the committee and sees each account and the kinds of deal each asset allows.")
    .blocks(1);
    t.step(zones, spec);
}

fn issue(t: &mut Tracer, zones: &mut [&mut Scenario], k: usize, setup: bool) {
    let z = zone_name(k);
    zones[k].issue().expect("issue");
    let spec = Spec::new(
        agent(k, "gbp_agent"),
        "issue",
        format!("{z}GBP agent issues 1,000,000 GBP to Northgate's owner and EUR agent issues 1,000,000 EUR to Harbour's; the sequencer settles both agent legs in one batch"),
    )
    .setup(setup)
    .plain(
        format!("{z}The GBP and EUR agents issue cash"),
        "The GBP agent issues 1,000,000 GBP to Northgate and the EUR agent issues 1,000,000 EUR to Harbour. Each payment is a private note that only its owner and that asset's agent can read.",
    )
    .roles(&[
        ("sequencer", sequencer(k)),
        ("regulator", regulator(k)),
        ("counterparty", "northgate"),
        ("agent", agent(k, "gbp_agent")),
    ])
    .cells(
        deal(None)
            .set("sequencer", "sender", Visible, "Each agent sends its issue to the sequencer directly.")
            .set("sequencer", "asset", Visible, "An agent's leg shows the sequencer the asset.")
            .set("agent", "sender", Visible, "The agent issues the note itself."),
    )
    .sees("public", "The public sees one new zone state and a proof. It does not see the amounts or who received them.")
    .label("Issue")
    .sees("agent", "The GBP agent issued Northgate's note and can read it. It cannot read Harbour's EUR.")
    .sees("sequencer", "The sequencer sees that the GBP and EUR agents each sent an issue of their asset. It cannot see the amounts or who received them.")
    .sees("counterparty", "Northgate sees the 1,000,000 GBP issued to it.")
    .sees("regulator", "The regulator can read the issues only under a grant on one of the banks for this day.")
    .blocks(1);
    t.step(zones, spec);
}

fn swap(t: &mut Tracer, zones: &mut [&mut Scenario], setup: bool) {
    let s = &mut *zones[0];
    let swapped = s.swap().expect("swap");
    assert_eq!((swapped.alice_gbp, swapped.bob_eur), (900_000, 885_000));
    let spec = Spec::new(
        "northgate",
        "swap",
        "Northgate and Harbour each prove one leg of a GBP-for-EUR swap, each with a proof of the swap rule; the sequencer settles both legs in one batch",
    )
    .setup(setup)
    .plain(
        "Northgate swaps 100,000 GBP for Harbour's 115,000 EUR",
        "Each bank proves its own side of the deal, and a rule proof on each side shows that it matches the agreed terms. The zone settles both sides in one batch or neither, so no bank pays without being paid.",
    )
    .roles(&DEAL_ROLES)
    .cells(deal(None))
    .sees("public", "The public sees one new zone state and a proof. It cannot tell that a swap happened, between whom, or for how much.")
    .sees("sequencer", "The sequencer learns that Northgate sent a deal. It cannot read the assets, the amounts or the other bank.")
    .sees("counterparty", "Harbour agreed the terms and receives 100,000 GBP.")
    .sees("agent", "The GBP agent reads Harbour's new 100,000 GBP note and Northgate's 900,000 GBP change. It cannot read the EUR side.")
    .sees("regulator", "The regulator can read the deal only under a grant on one of the banks for this day.")
    .label("Swap")
    .command("Swap 100,000 GBP for Harbour's 115,000 EUR")
    .blocks(1);
    t.step(zones, spec);
}

/// Deposit, the empty batch that takes it in, and the shield: three steps.
fn shield(t: &mut Tracer, zones: &mut [&mut Scenario], setup: bool) {
    let s = &mut *zones[0];
    let shielded = s.deposit_and_shield().expect("deposit and shield");
    assert_eq!(shielded.alice_tbill, 500_000);
    let ethereum = ("counterparty", "tbill_agent");
    let deposit = Spec::new(
        "northgate",
        "deposit",
        "Northgate mints 500,000 T-bill tokens, approves the policy contract and deposits them with a lock; the policy contract appends the deposit to the inbox",
    )
    .setup(setup)
    .plain(
        "Northgate puts 500,000 T-bill tokens into the zone's contract on Ethereum",
        "Northgate holds public T-bill tokens on Ethereum and locks them in the zone's contract. A deposit is public: anyone sees its address and the amount.",
    )
    .roles(&[("sequencer", "sequencer"), ("regulator", "regulator"), ("agent", ethereum.1)])
    .cells(public_move("recipient", "The deposit carries a lock. The zone owner that will receive the note stays hidden."))
    .sees("public", "The public sees Northgate's address deposit 500,000 T-bill tokens.")
    .sees("sequencer", "The sequencer sees the same public deposit. It does not see which zone owner will receive the tokens.")
    .sees("counterparty", "No other bank takes part in a deposit.")
    .sees("agent", "The T-bill agent sees the same public deposit. It does not see which zone owner will receive the tokens.")
    .sees("regulator", "The regulator sees the same public deposit. It does not see which zone owner will receive the tokens.")
    .label("Deposit")
    .command("Deposit 500,000 T-bill tokens into the zone's contract")
    .blocks(1);
    t.step(zones, deposit);
    let due = Spec::new(
        "sequencer",
        "submit",
        "Once the deposit is due, the sequencer posts a batch that applies the inbox entry as a deposit voucher",
    )
    .setup(setup)
    .plain(
        "The zone takes in the deposit",
        "Anything placed in the zone's inbox on Ethereum becomes due after a fixed delay, and the next batch must take it. This batch records the deposit for Northgate to claim.",
    )
    .roles(&[("sequencer", "sequencer"), ("regulator", "regulator")])
    .cells(empty_batch())
    .everyone_sees(BATCH_SEES)
    .label("Take in")
    .command("Post the batch that takes in the deposit")
    .blocks(1);
    t.step(zones, due);
    let shield = Spec::new(
        "northgate",
        "shield",
        "Northgate spends the deposit voucher with its secret and creates a 500,000 T-bill note for its owner; the sequencer settles the shield",
    )
    .setup(setup)
    .plain(
        "Northgate's T-bills become a private note",
        "Northgate proves it knows the deposit's secret and turns it into a private T-bill note. From here on, the public cannot see what it does with it.",
    )
    .roles(&[("sequencer", "sequencer"), ("regulator", "regulator"), ("agent", "tbill_agent")])
    .cells(
        deal(None)
            .row("public", &["sender", "amount", "asset"], Inferable, "The shield spends a public deposit, whose address, token and amount are known.")
            .row("sequencer", &["sender", "amount", "asset"], Inferable, "The shield spends a public deposit, whose address, token and amount are known.")
            .row("counterparty", &DEAL, Level::NotApplicable, "A shield has no counterparty.")
            .set("counterparty", "linkage", Level::NotApplicable, "A shield has no counterparty.")
            .set("agent", "sender", KeyGated, "It opens the new T-bill note."),
    )
    .sees("public", "The public sees a new zone state. It can guess that the deposit was claimed, but not by which zone owner.")
    .sees("sequencer", "The sequencer can guess that Northgate's deposit was claimed. It cannot see which zone owner holds the new note.")
    .sees("counterparty", "No other bank takes part in a shield.")
    .sees("agent", "The T-bill agent reads the new 500,000 T-bill note and whose it is.")
    .sees("regulator", "The regulator can read the new note only under a grant on Northgate for this day.")
    .label("Shield")
    .command("Turn the deposit into a private T-bill note")
    .blocks(1);
    t.step(zones, shield);
}

fn draw(t: &mut Tracer, zones: &mut [&mut Scenario], setup: bool, missed: bool) {
    let s = &mut *zones[0];
    let env = s.env.clone();
    let (gbp, tbill) = (s.assets.gbp, s.assets.tbill);
    let before = (
        s.alice.balance(&env, &gbp).expect("balance"),
        s.alice.balance(&env, &tbill).expect("balance"),
    );
    let drawn = s.draw().expect("draw");
    let loan = s.alice.loans.last().expect("the loan").body;
    t.state(
        "Loan terms both banks sign",
        json!({
            "principal": format!("{} GBP", n(loan.principal)),
            "repayment": format!("{} GBP", n(loan.repayment)),
            "tenor": format!("{} s", loan.tenor),
            "collateral": format!("{} T-bill", n(loan.c_amount)),
            "haircut": format!("{}%", loan.haircut / 100),
            "price": "0.99 GBP per T-bill, signed by the price source",
        }),
    );
    let spec = Spec::new(
        "northgate",
        "draw",
        format!(
            "Harbour's lender leg pays {} GBP and Northgate's borrower leg locks {} T-bills in a joint loan note, priced by the price source's signed round; the sequencer settles both",
            n(loan.principal),
            n(loan.c_amount)
        ),
    )
    .setup(setup)
    .plain(
        "Northgate borrows 80,000 GBP from Harbour for one hour against T-bills",
        if missed {
            "Harbour lends 80,000 GBP and Northgate locks 100,000 T-bills in a loan note that neither bank can spend alone. This time Northgate will not repay."
        } else {
            "Harbour lends 80,000 GBP and Northgate locks 100,000 T-bills in a loan note that neither bank can spend alone. The proof checks the T-bills' value against a signed price, less a 10% haircut."
        },
    )
    .roles(&DEAL_ROLES)
    .cells(deal(Some("It sees the principal and, at repayment, the amount repaid, which fixes rate times tenor.")))
    .sees("public", "The public sees one new zone state and a proof. It cannot tell that a loan was made.")
    .sees("agent", "The GBP agent reads the 80,000 GBP note Northgate receives, which gives it the principal. It cannot open the loan note, which holds T-bills.")
    .sees("sequencer", "The sequencer learns that Northgate sent a deal. It cannot read the assets, the amounts or the loan terms.")
    .sees("counterparty", "Harbour agreed the terms: it lends 80,000 GBP for one hour against 100,000 T-bills.")
    .sees("regulator", "The regulator can read the loan only under a grant on one of the banks for this day.")
    .label("Borrow")
    .command("Borrow 80,000 GBP from Harbour against 100,000 T-bills")
    .blocks(1);
    t.step(zones, spec);
    assert_eq!(
        (drawn.alice_gbp, drawn.alice_tbill),
        (before.0 + 80_000, before.1 - 100_000)
    );
}

fn repay(t: &mut Tracer, zones: &mut [&mut Scenario]) {
    let s = &mut *zones[0];
    let env = s.env.clone();
    let harbour_gbp = s.bob.balance(&env, &s.assets.gbp).expect("balance");
    let repaid = s.repay().expect("repay");
    assert_eq!(
        (repaid.alice_tbill, repaid.bob_gbp),
        (500_000, harbour_gbp + 80_001)
    );
    let spec = Spec::new(
        "northgate",
        "repay",
        "Northgate's repay leg consumes the loan note, pays Harbour 80,001 GBP and returns its 100,000 T-bills; the sequencer settles it",
    )
    .plain(
        "Northgate repays the loan and gets its T-bills back",
        "Northgate pays back 80,001 GBP: the principal plus one hour of interest. The same step releases its T-bills, so it cannot get them back without paying.",
    )
    .roles(&DEAL_ROLES)
    .cells(deal(Some("With the principal it saw at the draw, the repayment fixes rate times tenor, and the timing suggests the tenor.")))
    .sees("public", "The public sees one new zone state and a proof.")
    .sees("counterparty", "Harbour receives 80,001 GBP.")
    .sees("sequencer", "The sequencer learns that Northgate sent a deal. It cannot read the assets, the amounts or the other bank.")
    .sees("agent", "The GBP agent reads the 80,001 GBP Harbour receives. With the 80,000 GBP it saw at the draw, it can work out the interest.")
    .sees("regulator", "The regulator can read the repayment only under a grant on one of the banks for this day.")
    .label("Repay")
    .command("Repay Harbour 80,001 GBP")
    .blocks(1);
    t.step(zones, spec);
}

/// Unshield and payout: two steps.
fn unshield(t: &mut Tracer, zones: &mut [&mut Scenario]) {
    let s = &mut *zones[0];
    let paid = s.unshield_and_pay_out().expect("unshield and payout");
    assert_eq!(paid.alice_tokens, alloy::primitives::U256::from(100_000));
    let out = Spec::new(
        "northgate",
        "withdraw",
        "Northgate's unshield leg spends 100,000 T-bills of its notes and writes a withdrawal record to its Ethereum account; the batch passes the record to the policy contract",
    )
    .plain(
        "Northgate moves 100,000 T-bills back to Ethereum",
        "Northgate spends a private T-bill note, and the batch writes a public withdrawal record for its Ethereum address. Any payment out of the zone shows its token, amount and address.",
    )
    .roles(&[("sequencer", "sequencer"), ("regulator", "regulator"), ("agent", "tbill_agent")])
    .cells(public_move("sender", "The zone owner whose note is spent stays hidden.").set("agent", "sender", KeyGated, "It opens the spent T-bill note's change."))
    .sees("public", "The public sees a withdrawal of 100,000 T-bill tokens to Northgate's address. It does not see which notes paid for it.")
    .sees("sequencer", "The sequencer sees the same public withdrawal. It does not see which notes paid for it.")
    .sees("counterparty", "No other bank takes part in a withdrawal.")
    .sees("agent", "The T-bill agent sees the public withdrawal and reads the spent note's change, so it knows whose notes paid for it.")
    .sees("regulator", "The regulator sees the same public withdrawal. It does not see which notes paid for it.")
    .label("Withdraw")
    .command("Move 100,000 T-bills back to your Ethereum address")
    .blocks(1);
    t.step(zones, out);
    let pay = Spec::new(
        "northgate",
        "payout",
        "Northgate calls pay on the withdrawal record; the policy contract transfers 100,000 T-bill tokens to its address",
    )
    .plain(
        "Northgate collects the T-bills on Ethereum",
        "Anyone can trigger the payment of a withdrawal record. The zone's contract sends the tokens to the address the record names.",
    )
    .roles(&[("sequencer", "sequencer"), ("regulator", "regulator"), ("agent", "tbill_agent")])
    .cells(public_move("sender", "The transfer comes from the zone's contract."))
    .sees("public", "The public sees the zone's contract send 100,000 T-bill tokens to Northgate's address.")
    .sees("sequencer", "The sequencer sees the same public transfer to Northgate's address.")
    .sees("counterparty", "No other bank takes part in a payout.")
    .sees("agent", "The T-bill agent sees the same public transfer to Northgate's address.")
    .sees("regulator", "The regulator sees the same public transfer to Northgate's address.")
    .label("Collect")
    .command("Collect 100,000 T-bill tokens on Ethereum")
    .blocks(1);
    t.step(zones, pay);
}

fn finish(t: Tracer) {
    t.finish();
}

fn zone_name(k: usize) -> &'static str {
    ["", "Zone B: "][k]
}

fn sequencer(k: usize) -> &'static str {
    ["sequencer", "sequencer_b"][k]
}

fn regulator(k: usize) -> &'static str {
    ["regulator", "regulator_b"][k]
}

fn committee(k: usize) -> &'static str {
    ["committee", "committee_b"][k]
}

fn agent(k: usize, id: &'static str) -> &'static str {
    match (k, id) {
        (0, id) => id,
        (_, "gbp_agent") => "gbp_agent_b",
        (_, "eur_agent") => "eur_agent_b",
        _ => "tbill_agent_b",
    }
}

/// Deployment, registry setup and the owners and rules, as setup steps.
fn admitted(title: &str, summary: &str, scenario: &'static str) -> (Scenario, Tracer) {
    let mut s = deployed();
    let mut t = Tracer::new(scenario, title, summary, &[&s]);
    deploy_step(&mut t, &mut [&mut s]);
    register(&mut t, &mut [&mut s], 0);
    owners_and_rules(&mut t, &mut [&mut s], 0);
    (s, t)
}

/// Also the issues, the swap and the shield as setup: Northgate holds 900,000 GBP and 500,000
/// T-bills in the zone, Harbour 100,000 GBP.
fn funded(title: &str, summary: &str, scenario: &'static str) -> (Scenario, Tracer) {
    let (mut s, mut t) = admitted(title, summary, scenario);
    issue(&mut t, &mut [&mut s], 0, true);
    swap(&mut t, &mut [&mut s], true);
    shield(&mut t, &mut [&mut s], true);
    (s, t)
}

/// Northgate's and Harbour's legs of the swap, salted afresh.
fn swap_legs(s: &mut Scenario) -> [LegWitness; 2] {
    let env = s.env.clone();
    let (gbp, eur) = (s.assets.gbp, s.assets.eur);
    // The time the valid swap after it proves at; the clock does not move for the refusal.
    let now = s.clock.now() + s.params().anchor_age;
    s.alice.follower.sync().expect("sync");
    let anchor = roles::anchor(s.alice.follower.state(), now).expect("anchor");
    let to_bob = s.bob.owner_address(&env, &gbp);
    let to_alice = s.alice.owner_address(&env, &eur);
    let terms = Terms {
        vkeys: [SWAP.vkey().0; 2],
        body: rule_swap::body([
            rule_swap::Payment {
                asset: gbp,
                amount: 100_000,
                to: s.bob.owner(&env, &gbp),
            },
            rule_swap::Payment {
                asset: eur,
                amount: 115_000,
                to: s.alice.owner(&env, &eur),
            },
        ]),
    };
    let salt = s.alice.salt();
    let leg = |index: u8, asset, amount, to| RuleLeg {
        salt,
        terms: terms.clone(),
        index,
        anchor,
        outputs: vec![Output { asset, amount, to }],
        partner: None,
    };
    let leg0 = s
        .alice
        .rule_leg(&env, leg(0, gbp, 100_000, to_bob))
        .expect("Northgate's leg");
    let leg1 = s
        .bob
        .rule_leg(&env, leg(1, eur, 115_000, to_alice))
        .expect("Harbour's leg");
    [leg0, leg1]
}

/// Harbour offers Northgate 90,000 GBP against 100,000 T-bills; Harbour's own leg refuses it.
fn over_limit_draw(t: &mut Tracer, zones: &mut [&mut Scenario]) {
    let s = &mut *zones[0];
    // The time the valid draw after it proves at; the clock does not move for the refusal.
    let now = s.clock.now() + s.params().anchor_age;
    let offer = s.loan_offer(now, 90_000).expect("loan terms");
    let salt = s.bob.salt();
    let lender = s
        .bob
        .draw_leg(&s.env, salt, &offer.body, offer.owners, offer.anchor);
    assert!(
        matches!(lender, Err(Error::Invalid(Invalid::Undercollateralized))),
        "{:?}",
        lender.err()
    );
    t.state(
        "Harbour's lender leg, checked before proving",
        json!({
            "principal": "90,000 GBP",
            "collateral": "100,000 T-bill at 0.99 GBP",
            "haircut": "10%",
            "collateral value after haircut": "89,100 GBP",
            "leg statement": "Undercollateralized",
        }),
    );
    let spec = Spec::new(
        "harbour",
        "reject",
        "Harbour's lender leg for a 90,000 GBP draw against 100,000 T-bills fails the leg statement with Undercollateralized",
    )
    .plain(
        "A loan larger than the collateral covers is refused",
        "Northgate asks for 90,000 GBP against 100,000 T-bills. At 0.99 GBP each, less a 10% haircut, the T-bills cover 89,100 GBP, so the loan fails its proof and no bank can get the zone to accept it.",
    )
    .roles(&roles("northgate", "gbp_agent"))
    .cells(refused())
    .sees("public", "Nothing reaches Ethereum.")
    .sees("sequencer", "The sequencer sees nothing; the leg fails at Harbour and never leaves the bank.")
    .sees("counterparty", "Northgate knows the terms, since the two banks agreed them before either proved its side.")
    .sees("agent", "The GBP agent sees nothing; the leg never leaves Harbour.")
    .sees("regulator", "The regulator sees nothing; the leg never leaves Harbour, so there is no record to read.")
    .label("Refused loan")
    .command("Lend Northgate 90,000 GBP against 100,000 T-bills")
    .blocks(0);
    t.step(zones, spec);
}

/// The swap legs proved without their rule proofs fail.
fn unproven_swap(t: &mut Tracer, zones: &mut [&mut Scenario]) {
    let s = &mut *zones[0];
    let legs = swap_legs(s);
    let unproven = s.prover.prove_leg(&legs[0], None);
    assert!(
        matches!(unproven, Err(Error::Invalid(Invalid::ExternalRuleUnproven))),
        "{:?}",
        unproven.err()
    );
    t.state(
        "Northgate's swap leg, proved without a rule proof",
        json!({ "rule": "GBP-for-EUR swap", "rule proof": "none", "leg statement": "ExternalRuleUnproven" }),
    );
    let spec = Spec::new(
        "northgate",
        "reject",
        "Northgate's swap leg names the swap rule's vkey but comes with no rule receipt; the leg statement fails with ExternalRuleUnproven",
    )
    .plain(
        "A swap without its rule proof is refused",
        "The GBP agent lets GBP move in a swap only under the swap rule, which binds both sides to the agreed terms. A leg that skips the rule proof cannot itself be proved, so it never leaves the bank.",
    )
    .roles(&DEAL_ROLES)
    .cells(refused())
    .sees("public", "Nothing reaches Ethereum.")
    .sees("sequencer", "The sequencer sees nothing; the leg fails at Northgate and never leaves the bank.")
    .sees("counterparty", "Harbour knows the terms, since the two banks agreed them before either proved its side.")
    .sees("agent", "The GBP agent sees nothing; the leg never leaves Northgate.")
    .sees("regulator", "The regulator sees nothing; the leg never leaves Northgate, so there is no record to read.")
    .label("Refused swap")
    .command("Send your swap leg without its rule proof")
    .blocks(0);
    t.step(zones, spec);
}

/// Zone B posts a regular batch for the joint legs to anchor to, then the joint post.
fn cross_zone(t: &mut Tracer, zones: &mut [&mut Scenario]) {
    let [a, b] = zones else {
        unreachable!("two zones")
    };
    b.post_next().expect("a zone B batch");
    let [in_a, in_b] = scenario::cross_zone_swap(a, b).expect("cross-zone swap");
    assert_eq!((in_a.bob_gbp, in_b.alice_eur), (200_000, 115_000));
    let spec = Spec::new(
        "northgate",
        "swap",
        "Zone B posts a regular batch; then Northgate's leg in zone A and Harbour's leg in zone B name each other's zone, and zone A's sequencer couriers one joint post with both zones' updates and proofs, which EEZ verifies together",
    )
    .plain(
        "Northgate and Harbour swap across two zones in one step",
        "Northgate pays 100,000 GBP in zone A, and Harbour pays 115,000 EUR in zone B. Each zone proves its own side, and Ethereum accepts both new zone states in one transaction or neither.",
    )
    .roles(&DEAL_ROLES)
    .cells(deal(None))
    .sees("public", "The public sees both zones move to new states in one transaction. It cannot read the amounts, the assets or the banks.")
    .sees("regulator", "Each zone's regulator can read its own zone's leg, only under a grant.")
    .sees("sequencer", "The sequencer learns that Northgate sent a deal. It cannot read the assets, the amounts or the other bank.")
    .sees("counterparty", "Harbour agreed the terms and receives 100,000 GBP in zone A.")
    .sees("agent", "The GBP agent reads Harbour's new 100,000 GBP note and Northgate's 800,000 GBP change. It cannot read the EUR side in zone B.")
    .label("Cross-zone swap")
    .command("Swap 100,000 GBP in zone A for Harbour's 115,000 EUR in zone B")
    .blocks(2);
    t.step(zones, spec);
}

/// After the day ends, the regulator gets a grant on Northgate's day and reads its legs.
fn disclose(t: &mut Tracer, zones: &mut [&mut Scenario]) {
    let s = &mut *zones[0];
    let day = (s.clock.now() / DAY) as u32;
    let release_at = (u64::from(day) + 1) * DAY + s.params().skew;
    s.clock.wait(release_at - s.clock.now());
    s.post_at(release_at).expect("batch after the day");
    let spec = Spec::new(
        "sequencer",
        "submit",
        "The sequencer posts a batch after the end of the day plus skew, so the day's records are final",
    )
    .plain(
        "The day ends",
        "A committee member releases keys for a day only once that day is over, so no record of it can still change.",
    )
    .roles(&[("sequencer", "sequencer"), ("regulator", "regulator")])
    .cells(empty_batch())
    .everyone_sees(BATCH_SEES)
    .label("Day ends")
    .command("Post the first batch after the day ends")
    .blocks(1);
    t.step(zones, spec);

    let s = &mut *zones[0];
    let env = s.env.clone();
    let grant = Grant {
        n: 1,
        entity: s.alice.entity,
        first: day,
        last: day,
    };
    let ak = s.alice.ak;
    let [regulator, approver, ..] = &mut s.committee[..] else {
        unreachable!("three parties")
    };
    let request = regulator.request_grant(&env, grant).expect("request");
    approver
        .approve_grant(&env, grant, &request)
        .expect("approve");
    let shares = approver.release(&env, 1, day).expect("release");
    let dsk = *regulator
        .day_keys_of(&env, 1, day, &shares)
        .expect("day keys")
        .get(&ak)
        .expect("Northgate's day key");
    regulator.follower.sync().expect("sync");
    let zh = env.zh();
    let read: Vec<_> = regulator
        .follower
        .state()
        .legs
        .iter()
        .filter_map(|applied| {
            let leg = &applied.data;
            let pt = ciphertext::open_leg_ct(
                &zh,
                &dsk,
                &leg.leg_ct,
                &leg.match_id,
                leg.index,
                applied.partner.as_ref(),
            )?;
            Some((leg.clone(), pt))
        })
        .collect();
    assert!(
        read.len() >= 6,
        "the regulator reads Northgate's legs of the day: {}",
        read.len()
    );
    t.message(
        "committee",
        "regulator",
        "committee",
        json!({ "grant": 1, "bank": "Northgate Bank", "first day": day, "last day": day }),
    );
    t.message(
        "committee",
        "committee",
        "regulator",
        json!({ "grant": 1, "approved": true, "day key shares released": shares.len() }),
    );
    let names = trace::owner_names(s);
    let key = format!("Northgate day {day}");
    t.key(
        "regulator",
        &key,
        &dsk,
        &format!("Northgate Bank's records of day {day}, released under grant 1"),
    );
    let zone = *zh.zone_id();
    for (leg, pt) in &read {
        let at = *t
            .legs
            .get(&(leg.match_id, leg.index))
            .expect("a recorded carrier for each leg");
        t.sealed_leg(
            "Northgate's leg, read under grant 1",
            "regulator",
            &key,
            at,
            leg,
            &zone,
        );
        t.state(
            "Northgate's leg, as the regulator reads it",
            leg_json(s, &names, pt),
        );
    }
    let spec = Spec::new(
        "regulator",
        "disclose",
        format!(
            "The regulator signs grant 1 on Northgate's LEI for one day; committee party 2 approves it and releases its day key shares; the regulator derives Northgate's day key and opens {} leg ciphertexts",
            read.len()
        ),
    )
    .plain(
        "The regulator reads Northgate's deals for the day",
        format!(
            "The regulator asks to read Northgate's records for the day, and a second committee member approves. With Northgate's key for that day, the regulator opens all {} of its legs: what Northgate spent and created, and for whom. Harbour's own records, and Northgate's records on other days, stay closed.",
            read.len()
        ),
    )
    .roles(&[("sequencer", "sequencer"), ("regulator", "regulator"), ("counterparty", "harbour")])
    .cells(
        Cells::new()
            .row("regulator", &DEAL, Visible, "The grant opens Northgate's legs of that day.")
            .set("regulator", "linkage", Visible, "It sees all of Northgate's activity that day.")
            .row("public", &DEAL, Hidden, "Nothing about the grant reaches Ethereum.")
            .row("sequencer", &DEAL, Hidden, "Nothing about the grant reaches the sequencer.")
            .row("counterparty", &DEAL, Hidden, "Harbour does not learn that Northgate was read.")
            .row("agent", &DEAL, Hidden, "The grant gives the asset agents nothing new."),
    )
    .sees("regulator", "The regulator sees each of Northgate's deals that day: amounts, assets and the other side.")
    .sees("counterparty", "Harbour does not learn that Northgate was read.")
    .sees("public", "The public sees nothing; the grant and the keys never reach Ethereum.")
    .sees("sequencer", "The sequencer sees nothing; the grant never reaches it.")
    .sees("agent", "The asset agents learn nothing new from the grant.")
    .label("Read records")
    .command("Read Northgate's records for the day");
    t.step(zones, spec);
}

// ---------------------------------------------------------------------------------------
// Traces
// ---------------------------------------------------------------------------------------

#[test]
fn eez_trading_day() {
    on_large_stack(|| {
        let mut a = deployed();
        let mut b = {
            let _forge = FORGE.lock().unwrap_or_else(PoisonError::into_inner);
            a.join(&zone::B, mode().1).expect("zone B deployment")
        };
        let mut t = Tracer::new(
            "eez_trading_day",
            "Two banks trade through private zones for a day",
            "Northgate Bank and Harbour Bank are members of a private zone on Ethereum. In one day they swap GBP for EUR, swap again across a second zone, move T-bills in from Ethereum, borrow cash against them and move some back out. Two deals that break the rules are refused at the bank that tries them. After the day ends, the regulator reads Northgate's records for that day, and nothing else.",
            &[&a, &b],
        );
        let zones = &mut [&mut a, &mut b];
        deploy_step(&mut t, zones);
        // Zone B first, so zone A's newest state is recent enough for its first deal.
        for k in [1, 0] {
            register(&mut t, zones, k);
            owners_and_rules(&mut t, zones, k);
            issue(&mut t, zones, k, true);
        }
        unproven_swap(&mut t, zones);
        swap(&mut t, zones, false);
        cross_zone(&mut t, zones);
        shield(&mut t, zones, false);
        over_limit_draw(&mut t, zones);
        draw(&mut t, zones, false, false);
        repay(&mut t, zones);
        unshield(&mut t, zones);
        disclose(&mut t, zones);
        t.chapters(&[
            (
                "swap",
                "Swap",
                "Northgate first tries a swap without its rule proof, then swaps GBP for EUR with Harbour in one zone and again across two zones.",
                "The refused swap never left Northgate. Each valid swap settled both sides or neither, and the public saw only new zone states and proofs.",
                &[7, 8, 9],
            ),
            (
                "bring-in-t-bills",
                "Bring in T-bills",
                "Northgate moves 500,000 T-bill tokens from Ethereum into the zone and turns them into a private note.",
                "The deposit was public, with Northgate's address and the amount. Once it became a private note, only the T-bill agent could read it, and the regulator only under a grant.",
                &[10, 11, 12],
            ),
            (
                "borrow",
                "Borrow",
                "Northgate borrows GBP from Harbour for one hour against its T-bills, after a first request for more than the T-bills cover.",
                "The oversized loan was refused at Harbour and never left the bank. The public saw only new zone states, while the GBP agent could work out the interest from the notes it read.",
                &[13, 14, 15],
            ),
            (
                "close-the-day",
                "Close the day",
                "Northgate moves 100,000 T-bills back to Ethereum, the day ends, and the regulator reads Northgate's records for that day.",
                "The withdrawal was public, but not which notes paid for it. Under a grant that a second committee member approved, the regulator read all of Northgate's deals of the day, and Harbour, the sequencer and the public learned nothing of it.",
                &[16, 17, 18, 19],
            ),
        ]);
        finish(t);
    });
}

#[test]
fn eez_loan_default() {
    on_large_stack(|| {
        let (mut s, mut t) = funded(
            "A lender takes the collateral after a missed repayment",
            "Northgate Bank borrows 80,000 GBP from Harbour Bank against 100,000 T-bills and does not repay. Harbour's claim one second before the claim time is refused. Once the claim time passes, Harbour takes the T-bills without any action or key from Northgate.",
            "eez_loan_default",
        );
        let zones = &mut [&mut s];
        draw(&mut t, zones, false, true);
        let s = &mut *zones[0];
        let h = s.sequencer.follower.state().h;
        let p = s.params();
        let tenor = s.bob.loans[0].body.tenor;
        let claim_time = s.clock.now() - h + tenor + p.grace;
        let at = claim_time - 1 + h;
        s.clock.wait(at - s.clock.now());
        s.post_at(at).expect("batch before the claim time");
        let spec = Spec::new(
            "sequencer",
            "submit",
            "The sequencer posts a batch at zone time claim time − 1 s",
        )
        .plain(
            "The deadline passes, with one second of grace left",
            "Northgate has missed the repayment deadline. The grace period after it has one second left.",
        )
        .roles(&[("sequencer", "sequencer"), ("regulator", "regulator")])
        .cells(empty_batch())
        .everyone_sees(BATCH_SEES)
        .label("Deadline")
        .command("Post a batch one second before the claim time")
        .blocks(1);
        t.step(zones, spec);

        let s = &mut *zones[0];
        let now = s.clock.wait(p.anchor_age);
        let early = s.bob.close(&s.env, now, 0);
        assert!(
            matches!(early, Err(Error::Invalid(Invalid::ClaimBeforeClaimTime))),
            "{:?}",
            early.err()
        );
        t.state(
            "Harbour's claim leg, checked before proving",
            json!({ "anchored at zone time": claim_time - 1, "claim time": claim_time, "leg statement": "ClaimBeforeClaimTime" }),
        );
        let spec = Spec::new(
            "harbour",
            "reject",
            "Harbour's claim leg anchored one second before the claim time fails the leg statement with ClaimBeforeClaimTime",
        )
        .plain(
            "Harbour cannot take the T-bills early",
            "A claim is checked against the zone's clock, which the batches set. Before the claim time, no proof of a claim exists, so the T-bills stay locked.",
        )
        .roles(&roles("northgate", "tbill_agent"))
        .cells(refused())
        .sees("public", "Nothing reaches Ethereum.")
        .sees("sequencer", "The sequencer sees nothing; the claim fails at Harbour and never leaves the bank.")
        .sees("counterparty", "Northgate knows the loan's terms, since the two banks agreed them before the loan.")
        .sees("agent", "The T-bill agent sees nothing; the claim never leaves Harbour.")
        .sees("regulator", "The regulator sees nothing; the claim never leaves Harbour, so there is no record to read.")
        .label("Refused claim")
        .command("Claim the T-bills one second early")
        .blocks(0);
        t.step(zones, spec);

        let s = &mut *zones[0];
        s.post_next().expect("batch after the claim time");
        let spec = Spec::new(
            "sequencer",
            "submit",
            "The sequencer's next batch moves zone time past the claim time",
        )
        .plain(
            "The claim time passes",
            "The sequencer's next regular batch moves the zone's clock past the claim time.",
        )
        .roles(&[("sequencer", "sequencer"), ("regulator", "regulator")])
        .cells(empty_batch())
        .everyone_sees(BATCH_SEES)
        .label("Claim time")
        .command("Post the batch that passes the claim time")
        .blocks(1);
        t.step(zones, spec);

        let s = &mut *zones[0];
        let now = s.clock.wait(p.anchor_age);
        let claim = s.bob.close(&s.env, now, 0).expect("claim");
        let m = s.prover.prove_match(claim).expect("proved claim");
        s.sequencer
            .receive_match(&s.prover, m)
            .expect("checked match");
        s.post_next().expect("claim settles");
        assert_eq!(
            s.bob
                .balance(&s.env.clone(), &s.assets.tbill)
                .expect("balance"),
            100_000
        );
        let spec = Spec::new(
            "harbour",
            "claim",
            "Harbour's claim leg consumes the loan note after the claim time and creates a 100,000 T-bill note for its owner; the sequencer settles it",
        )
        .plain(
            "Harbour takes the T-bills",
            "Once the claim time has passed, Harbour takes the collateral without any action or key from Northgate. The loan note is spent, so Northgate can no longer repay it.",
        )
        .roles(&roles("northgate", "tbill_agent"))
        .cells(deal(Some("From the note the claim creates, it learns that the loan defaulted.")))
        .sees("public", "The public sees one new zone state and a proof.")
        .sees("agent", "The T-bill agent reads Harbour's new 100,000 T-bill note and learns that the loan defaulted.")
        .sees("sequencer", "The sequencer learns that Harbour sent a deal. It cannot read the assets, the amounts or the other bank.")
        .sees("counterparty", "Northgate knows the loan's terms and sees Harbour take its 100,000 T-bills.")
        .sees("regulator", "The regulator can read the claim only under a grant on one of the banks for this day.")
        .label("Claim")
        .command("Take the 100,000 T-bills Northgate locked")
        .blocks(1);
        t.step(zones, spec);
        finish(t);
    });
}

#[test]
fn eez_stress_and_governance() {
    on_large_stack(|| {
        let (mut s, mut t) = admitted(
            "The zone keeps working when its operator stops and its rules change",
            "While the sequencer posts nothing, Harbour Bank settles a payment to Northgate Bank through the inbox on Ethereum and posts the batch itself. Two committee members then pause and restart the zone, and change the contract that checks the zone's proofs after a waiting period.",
            "eez_stress_and_governance",
        );
        let zones = &mut [&mut s];
        issue(&mut t, zones, 0, true);

        let s = &mut *zones[0];
        let env = s.env.clone();
        let eur = s.assets.eur;
        let now = s.clock.wait(s.params().anchor_age);
        let to = s.alice.owner_address(&env, &eur);
        let transfer = s
            .bob
            .transfer(&env, now, &eur, 5_000, to)
            .expect("transfer");
        let m = s.prover.prove_match(transfer).expect("proved");
        let at = s.clock.next_batch();
        roles::append_match(&env, &s.prover, at, s.bob.account, &m).expect("append");
        let append = Spec::new(
            "harbour",
            "force",
            "The sequencer posts nothing; Harbour appends its transfer of 5,000 EUR to Northgate, with both leg seals, to the inbox; the policy contract checks both seals through the proof adapter",
        )
        .plain(
            "Harbour pays Northgate 5,000 EUR while the sequencer is silent",
            "Harbour puts its payment, with its proofs, straight into the zone's inbox on Ethereum and pays the inbox fee. Ethereum checks both proofs when it does.",
        )
        .roles(&roles("northgate", "eur_agent"))
        .cells(
            deal(None)
                .set("public", "sender", Visible, "Harbour appends from its own Ethereum address.")
                .set("public", "linkage", Visible, "The entry is tied to Harbour's Ethereum address.")
                .set("sequencer", "sender", Visible, "Harbour appends from its own Ethereum address."),
        )
        .sees("public", "The public sees that Harbour's address put an entry in the inbox. It cannot read the amount, the asset or the payee.")
        .sees("sequencer", "The sequencer sees that Harbour's address put an entry in the inbox. It cannot read the amount, the asset or the payee.")
        .sees("counterparty", "Northgate knows the payment: 5,000 EUR from Harbour.")
        .sees("agent", "The EUR agent reads the 5,000 EUR note for Northgate and Harbour's change.")
        .sees("regulator", "The regulator can read the payment only under a grant on one of the banks for this day.")
        .label("Pay via inbox")
        .command("Put a 5,000 EUR payment to Northgate in the inbox")
        .blocks(1);
        t.step(zones, append);

        let s = &mut *zones[0];
        let p = s.params();
        let at = s.clock.wait(p.force_delay + p.cadence + p.skew);
        s.bob.follower.sync().expect("sync");
        roles::post_batch(
            &env,
            &s.prover,
            s.bob.follower.state(),
            BatchPost {
                poster: s.bob.account,
                batch_time: at,
                block_time: at,
                included: Default::default(),
                leg_receipts: &[],
            },
        )
        .expect("Harbour's batch");
        assert_eq!(s.alice.balance(&env, &eur).expect("balance"), 5_000);
        let post = Spec::new(
            "harbour",
            "submit",
            "Once the entry is overdue, Harbour proves a batch of the due inbox entries and posts it to EEZ itself",
        )
        .plain(
            "Harbour settles the payment itself",
            "After the inbox delay, anyone with the batch data may post the next batch. Harbour does so, and its payment settles without the sequencer.",
        )
        .roles(&roles("northgate", "eur_agent"))
        .cells(
            empty_batch()
                .set("sequencer", "policy_state", Visible, "Harbour built and posted the batch.")
                .set("public", "sender", Visible, "Harbour posts the batch from its own address.")
                .row("public", &["recipient", "amount", "asset"], Hidden, ON_ETHEREUM)
                .set("counterparty", "amount", Visible, "Northgate opens its new 5,000 EUR note."),
        )
        .sees("counterparty", "Northgate receives 5,000 EUR.")
        .sees("public", "The public sees Harbour's address post a new zone state with a proof. It cannot read the amount, the asset or the payee.")
        .sees("sequencer", "The sequencer sees the new zone state that Harbour posted.")
        .sees("agent", "The EUR agent sees the new zone state that Harbour posted.")
        .sees("regulator", "The regulator sees the new zone state that Harbour posted.")
        .label("Self-post")
        .command("Post the overdue batch yourself")
        .blocks(1);
        t.step(zones, post);

        let resumed = zones[0].halt_and_resume().expect("halt and resume");
        assert_eq!(resumed.halt_total, 3600);
        for spec in [
            Spec::new("regulator", "halt", "Committee parties 1 and 2 approve a halt; the policy contract halts the zone")
                .plain(
                    "Two committee members pause the zone",
                    "Pausing the zone takes approvals from two of the three committee members on Ethereum. While it is paused, no batch settles and the zone's clock stops, so no loan deadline runs.",
                )
                .label("Pause")
                .command("Approve a pause of the zone")
                .cells(governance())
                .everyone_sees("each approval and the pause on Ethereum"),
            Spec::new("regulator", "resume", "One hour later, committee parties 1 and 3 approve a resume; the policy contract resumes the zone")
                .plain(
                    "Two committee members restart the zone an hour later",
                    "Any two committee members can restart the zone. Here the third member joins the regulator.",
                )
                .label("Restart")
                .command("Approve a restart of the zone")
                .cells(governance())
                .everyone_sees("each approval and the restart on Ethereum"),
            Spec::new("sequencer", "submit", "The sequencer posts the next batch; the zone's halt total h is 3,600 s")
                .plain(
                    "The zone carries on",
                    "The next batch settles as usual. The zone records that it was paused for one hour, and every deadline moves back by that hour.",
                )
                .label("Carry on")
                .command("Post the next batch")
                .cells(empty_batch())
                .everyone_sees(BATCH_SEES),
        ] {
            let spec = spec
                .roles(&[("sequencer", "sequencer"), ("regulator", "regulator")])
                .blocks(1);
            t.step(zones, spec);
        }

        let old = zones[0].env.zone.deployment.adapter;
        let switched = zones[0].switch_adapter().expect("adapter switch");
        assert_ne!(switched.new_adapter, old);
        for spec in [
            Spec::new("deployer", "deploy", "The deployer deploys a second proof adapter with the same verifier, program keys and approval addresses")
                .plain(
                    "A new proof adapter is deployed",
                    "The proof adapter is the contract that tells Ethereum how to check the zone's proofs. A new one is deployed next to the old one.",
                )
                .label("Deploy adapter")
                .command("Deploy a new proof adapter")
                .cells(governance())
                .everyone_sees("the new adapter on Ethereum"),
            Spec::new("regulator", "switch-adapter", "Committee parties 1 and 2 approve the choice of the new adapter; the adapter timelock starts")
                .plain(
                    "Two committee members choose the new adapter",
                    "Changing the adapter takes two committee approvals and a waiting period counted in zone time, so a bank that does not accept the change has time to leave.",
                )
                .label("Choose adapter")
                .command("Approve the switch to the new adapter")
                .cells(governance())
                .everyone_sees("each approval and the start of the waiting period on Ethereum"),
            Spec::new("sequencer", "submit", "A batch before the adapter timelock ends is still checked by the old adapter")
                .plain(
                    "Batches still use the old adapter during the wait",
                    "Until the waiting period ends, Ethereum checks the zone's batches as before.",
                )
                .label("Old adapter")
                .command("Post a batch during the wait")
                .cells(empty_batch())
                .everyone_sees(BATCH_SEES),
            Spec::new("sequencer", "submit", "A batch after the adapter timelock is checked by the new adapter")
                .plain(
                    "After the wait, batches use the new adapter",
                    "Once the waiting period has passed, the next batch is checked by the new adapter.",
                )
                .label("Switched")
                .command("Post a batch after the wait")
                .cells(empty_batch())
                .everyone_sees(BATCH_SEES),
        ] {
            let spec = spec
                .roles(&[("sequencer", "sequencer"), ("regulator", "regulator")])
                .blocks(1);
            t.step(zones, spec);
        }
        t.chapters(&[
            (
                "pay-without-the-sequencer",
                "Pay without the sequencer",
                "The sequencer stops posting, and Harbour still pays Northgate 5,000 EUR through the inbox on Ethereum.",
                "Harbour's payment settled without the sequencer. The public saw Harbour's address use the inbox, but not the amount, the asset or the payee.",
                &[4, 5],
            ),
            (
                "pause-and-restart",
                "Pause and restart",
                "Two committee members pause the zone, and an hour later two restart it.",
                "Each approval was public on Ethereum. The zone's clock stopped while it was paused, so every deadline moved back by that hour.",
                &[6, 7, 8],
            ),
            (
                "change-the-proof-adapter",
                "Change the proof adapter",
                "The committee replaces the contract that checks the zone's proofs, with a waiting period before the change takes effect.",
                "Each step was public on Ethereum. Batches used the old adapter until the waiting period ended, which gave any bank that did not accept the change time to leave.",
                &[9, 10, 11, 12],
            ),
        ]);
        finish(t);
    });
}
