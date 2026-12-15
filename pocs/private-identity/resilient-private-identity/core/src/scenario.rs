//! The recorded scenarios: their parties, their header copy and the moves each one
//! plays, shared by the native tests and the wasm build.

use serde::{
    Deserialize,
    Serialize,
};
use trace_recorder::Chapter;

use crate::trace::{
    CHECK_FIELDS,
    MPC,
    PUBLIC,
    RELYING_PARTY,
    ROTATION_FIELDS,
    STAKE_FIELDS,
};

pub const CHAIN_ID: u64 = 31337;

/// The first block's timestamp. Every later block is one second after the one before,
/// so every run builds the same chain.
pub const GENESIS_TIMESTAMP: u64 = 1_767_225_600;

/// Blocks a proposed MPC key waits before it can take effect (`TIMELOCK_BLOCKS`).
const TIMELOCK_BLOCKS: u64 = 14_400;

/// A party in a scenario. `account` is its Anvil account index, if it has one, and a
/// holder declares `attributes`: age_over_18, nationality (ISO 3166 numeric), a name
/// hash placeholder and the enrollment day.
pub struct Party {
    pub id: &'static str,
    pub label: &'static str,
    pub(crate) role: &'static str,
    pub account: Option<usize>,
    pub(crate) attributes: Option<[u64; 4]>,
}

pub const ALICE: Party = Party {
    id: "alice",
    label: "Alice",
    role: "holder: enrolls once from her own account, then proves attributes",
    account: Some(1),
    attributes: Some([1, 840, 0, 20178]),
};
pub const CAROL: Party = Party {
    id: "carol",
    label: "Carol",
    role: "second holder, enrolled from her own account",
    account: Some(3),
    // Carol is also over 18, so the age check cannot tell the two holders apart.
    attributes: Some([1, 276, 0, 20178]),
};
pub const THE_RELYING_PARTY: Party = Party {
    id: RELYING_PARTY,
    label: "Relying party",
    role: "verifier that asks for the age check and submits the proof on chain",
    account: Some(2),
    attributes: None,
};
pub const RELYING_PARTY_A: Party = Party {
    id: "relying_party_a",
    label: "Relying party A",
    role: "first service that asks for the age check and submits the proof on chain",
    account: Some(2),
    attributes: None,
};
pub const RELYING_PARTY_B: Party = Party {
    id: "relying_party_b",
    label: "Relying party B",
    role: "second service that asks for the age check and submits the proof on chain",
    account: Some(4),
    attributes: None,
};
pub const STRANGER: Party = Party {
    id: "stranger",
    label: "Another account",
    role: "an account that did not lock the deposit",
    account: Some(5),
    attributes: None,
};
pub const GOVERNANCE: Party = Party {
    id: "governance",
    label: "Governance",
    role: "deployer, governance multisig and guardian in this run",
    account: Some(0),
    attributes: None,
};
pub const GOVERNANCE_ONLY: Party = Party {
    id: "governance",
    label: "Governance",
    role: "deployer and governance multisig in this run",
    account: Some(0),
    attributes: None,
};
pub const GUARDIAN: Party = Party {
    id: "guardian",
    label: "Guardian",
    role: "can veto a pending MPC key change",
    account: Some(6),
    attributes: None,
};
pub(crate) const MPC_NETWORK: Party = Party {
    id: MPC,
    label: "MPC network",
    role: "threshold vOPRF network, 4 of 7, simulated in one process",
    account: None,
    attributes: None,
};

/// How many holders the registry holds when proofs are checked.
#[derive(Clone, Copy)]
pub(crate) enum Crowd {
    OnlyAlice,
    AliceAndCarol,
}

/// What one recorded run is, and the words its header carries.
pub struct Scenario {
    pub name: &'static str,
    pub(crate) title: &'static str,
    pub(crate) summary: &'static str,
    pub(crate) simplifications: Vec<&'static str>,
    pub parties: Vec<&'static Party>,
    pub(crate) observers: &'static [&'static str],
    pub(crate) fields: &'static [&'static str],
    pub(crate) crowd: Crowd,
    pub(crate) chapters: Vec<Chapter<'static>>,
    /// Who can veto a key change; the deploy names it.
    pub guardian: &'static Party,
    /// Each relying party's external nullifier takes its own address; otherwise 0.
    pub(crate) scoped: bool,
    pub moves: Vec<Move<'static>>,
}

fn chapter(
    id: &'static str,
    title: &'static str,
    preview: &'static str,
    recap: &'static str,
    steps: &[usize],
) -> Chapter<'static> {
    Chapter {
        id: id.into(),
        title: title.into(),
        preview: preview.into(),
        recap: recap.into(),
        steps: steps.to_vec(),
    }
}

const MPC_IN_PROCESS: &str = "The MPC network runs in one process: one secret split into seven shares, any four of which are combined. No operator runs separately and no request crosses a network, so no node sees a caller's network address or timing.";
const LINK_CHECK: &str = "The MPC network checks Alice's link proof off the chain with the bb command-line verifier, against the public inputs her prover last wrote to disk rather than the values in her request. No transaction records that check.";
const ONE_GOVERNANCE: &str = "One Anvil account deploys the contracts and plays both the governance multisig and the guardian. The spec gives governance to a 4-of-7 multisig and the veto to a separate guardian.";
const SELF_DECLARED: &str = "Alice declares her own attributes; nothing checks them against an identity document.";
const NO_RELAYER: &str = "Alice sends her enrollment from her own account with no relayer. The spec requires relayer infrastructure for a deployment that claims privacy.";
const SIMULATE_FIRST: &str =
    "Wallets simulate each call and do not broadcast one that the contracts refuse.";
const LOCAL_CHAIN: &str = "The chain is a local Anvil node.";

impl Scenario {
    pub fn age_check() -> Self {
        Self {
            name: "voprf_enrollment_and_age_proof",
            title: "Alice enrolls once and passes one age check",
            summary: "Alice locks a 0.1 ETH deposit to add one entry to the registry, then proves to a relying party that her entry says she is over 18. A second use of the same proof and a second entry for the same email are both refused.",
            simplifications: vec![
                MPC_IN_PROCESS,
                LINK_CHECK,
                ONE_GOVERNANCE,
                "The registry holds only Alice's entry, so any valid proof against its root can only be hers. In a busy registry the proof hides which entry proved.",
                SELF_DECLARED,
                NO_RELAYER,
                "The relying party derives its external nullifier from chain id 31337, verifier address 0 and scope 1, not from its own address and a hashed application name as the spec says, and nothing checks the value.",
                SIMULATE_FIRST,
                LOCAL_CHAIN,
            ],
            parties: vec![&ALICE, &THE_RELYING_PARTY, &GOVERNANCE, &MPC_NETWORK],
            observers: &[PUBLIC, RELYING_PARTY, MPC],
            fields: CHECK_FIELDS,
            crowd: Crowd::OnlyAlice,
            guardian: &GOVERNANCE,
            scoped: false,
            moves: vec![
                Move::Evaluate {
                    actor: ALICE.id,
                    email: ALICE_EMAIL,
                },
                Move::Enroll { actor: ALICE.id },
                Move::Prove {
                    actor: ALICE.id,
                    to: THE_RELYING_PARTY.id,
                },
                Move::Submit {
                    actor: THE_RELYING_PARTY.id,
                },
                // The same proof, submitted again.
                Move::Submit {
                    actor: THE_RELYING_PARTY.id,
                },
                // The same email gives the same enrollment nullifier.
                Move::Evaluate {
                    actor: ALICE.id,
                    email: ALICE_EMAIL,
                },
                Move::Enroll { actor: ALICE.id },
            ],
            chapters: vec![
                chapter(
                    "enroll",
                    "Enroll",
                    "Alice gets her enrollment tag from the MPC network and adds one entry to the registry with a 0.1 ETH deposit.",
                    "Alice's account now holds one entry and a 0.1 ETH deposit. No one, the MPC network included, saw her email or the attributes in her entry.",
                    &[1, 2],
                ),
                chapter(
                    "prove-age",
                    "Prove age",
                    "A relying party asks Alice to show that she is over 18.",
                    "The relying party and the public saw the question and the yes answer, and the registry refused a second use of the same proof. With only Alice in the registry, anyone who saw the check could tell the proof was hers.",
                    &[3, 4, 5],
                ),
                chapter(
                    "enroll-again",
                    "Enroll again",
                    "Alice tries to add a second entry with the same email.",
                    "The same email gave the same enrollment tag, so the registry refused the second entry. The MPC network could not tell that the request was a repeat, and the public saw nothing.",
                    &[6, 7],
                ),
            ],
        }
    }

    pub fn two_relying_parties() -> Self {
        Self {
            name: "voprf_age_proofs_at_two_relying_parties",
            title: "Alice passes age checks at two services",
            summary: "Alice and Carol each lock a 0.1 ETH deposit to add an entry to the registry. Alice then proves to relying party A and to relying party B that her entry says she is over 18, and each service receives a different use tag.",
            simplifications: vec![
                MPC_IN_PROCESS,
                "The MPC network checks each link proof off the chain with the bb command-line verifier, against the public inputs the prover last wrote to disk rather than the values in the request. No transaction records that check.",
                ONE_GOVERNANCE,
                "The registry holds two entries, Alice's and Carol's, so an observer can narrow any proof to their two accounts. A busy registry hides the holder among many.",
                "Alice and Carol share one in-process copy of the identity tree. The spec has each holder rebuild it from LeafInserted events.",
                "Holders declare their own attributes; nothing checks them against an identity document.",
                "Holders send their enrollment from their own account with no relayer. The spec requires relayer infrastructure for a deployment that claims privacy.",
                "Each relying party derives its external nullifier from chain id 31337, its own address and scope 1, not from a hashed application name as the spec says, and nothing checks the value.",
                LOCAL_CHAIN,
            ],
            parties: vec![
                &ALICE,
                &CAROL,
                &RELYING_PARTY_A,
                &RELYING_PARTY_B,
                &GOVERNANCE,
                &MPC_NETWORK,
            ],
            observers: &[PUBLIC, RELYING_PARTY, MPC],
            fields: CHECK_FIELDS,
            crowd: Crowd::AliceAndCarol,
            guardian: &GOVERNANCE,
            scoped: true,
            moves: vec![
                Move::Evaluate {
                    actor: ALICE.id,
                    email: ALICE_EMAIL,
                },
                Move::Enroll { actor: ALICE.id },
                Move::Evaluate {
                    actor: CAROL.id,
                    email: CAROL_EMAIL,
                },
                Move::Enroll { actor: CAROL.id },
                Move::Prove {
                    actor: ALICE.id,
                    to: RELYING_PARTY_A.id,
                },
                Move::Submit {
                    actor: RELYING_PARTY_A.id,
                },
                Move::Prove {
                    actor: ALICE.id,
                    to: RELYING_PARTY_B.id,
                },
                Move::Submit {
                    actor: RELYING_PARTY_B.id,
                },
            ],
            chapters: vec![
                chapter(
                    "enroll",
                    "Enroll",
                    "Alice and Carol each get an enrollment tag from the MPC network and add one entry to the registry.",
                    "The registry now holds two entries, each with a 0.1 ETH deposit. Everyone can see which accounts enrolled, but no one saw an email or the attributes in an entry.",
                    &[1, 2, 3, 4],
                ),
                chapter(
                    "check-at-a",
                    "Check at A",
                    "Relying party A asks Alice to show that she is over 18.",
                    "Relying party A and the public saw the question and the yes answer, but not which of the two entries gave it.",
                    &[5, 6],
                ),
                chapter(
                    "check-at-b",
                    "Check at B",
                    "Relying party B asks Alice the same question.",
                    "Relying party B received a different use tag from the one relying party A recorded, so the two services cannot match their checks by it. The public cannot tell whether one person or two passed.",
                    &[7, 8],
                ),
            ],
        }
    }

    pub fn unstake() -> Self {
        Self {
            name: "voprf_enrollment_unstake_refund",
            title: "Alice enrolls and takes her deposit back",
            summary: "Alice locks a 0.1 ETH deposit to add one entry to the registry, then removes the entry and gets the 0.1 ETH back. Another account's attempt to take her deposit is refused.",
            simplifications: vec![
                MPC_IN_PROCESS,
                LINK_CHECK,
                ONE_GOVERNANCE,
                SELF_DECLARED,
                NO_RELAYER,
                SIMULATE_FIRST,
                LOCAL_CHAIN,
            ],
            parties: vec![&ALICE, &STRANGER, &GOVERNANCE, &MPC_NETWORK],
            observers: &[PUBLIC, MPC],
            fields: STAKE_FIELDS,
            crowd: Crowd::OnlyAlice,
            guardian: &GOVERNANCE,
            scoped: false,
            moves: vec![
                Move::Evaluate {
                    actor: ALICE.id,
                    email: ALICE_EMAIL,
                },
                Move::Enroll { actor: ALICE.id },
                Move::Unstake {
                    actor: STRANGER.id,
                    holder: ALICE.id,
                },
                Move::Unstake {
                    actor: ALICE.id,
                    holder: ALICE.id,
                },
            ],
            chapters: Vec::new(),
        }
    }

    pub fn key_rotation() -> Self {
        Self {
            name: "voprf_mpc_key_rotation_and_veto",
            title: "Governance changes the MPC network's key",
            summary: "Governance proposes a new key for the MPC network, waits out 14,400 blocks and puts it into effect, and Alice then enrolls with a 0.1 ETH deposit under the new key. An early attempt to apply the key is refused, and the guardian cancels a second proposal.",
            simplifications: vec![
                MPC_IN_PROCESS,
                LINK_CHECK,
                "One Anvil account deploys the contracts and plays the governance multisig. The spec gives governance to a 4-of-7 multisig.",
                "Each new key comes from a freshly simulated network with a new secret, not from a resharing among the same operators.",
                "The run mines 14,400 empty blocks on the local chain to pass the waiting period.",
                "The spec accepts the previous key for 14,400 blocks after a change. The run does not exercise that grace period: the generated verifier reverts on a proof for the wrong key instead of returning false, so Enrollment.enroll never reaches its retry with the previous key.",
                SELF_DECLARED,
                NO_RELAYER,
                SIMULATE_FIRST,
                LOCAL_CHAIN,
            ],
            parties: vec![&ALICE, &GOVERNANCE_ONLY, &GUARDIAN, &MPC_NETWORK],
            observers: &[PUBLIC, MPC],
            fields: ROTATION_FIELDS,
            crowd: Crowd::OnlyAlice,
            guardian: &GUARDIAN,
            scoped: false,
            moves: vec![
                Move::Propose {
                    actor: GOVERNANCE_ONLY.id,
                },
                Move::Finalize {
                    actor: GOVERNANCE_ONLY.id,
                    wait: 0,
                },
                Move::Finalize {
                    actor: GOVERNANCE_ONLY.id,
                    wait: TIMELOCK_BLOCKS,
                },
                Move::Evaluate {
                    actor: ALICE.id,
                    email: ALICE_EMAIL,
                },
                Move::Enroll { actor: ALICE.id },
                Move::Propose {
                    actor: GOVERNANCE_ONLY.id,
                },
                Move::Veto { actor: GUARDIAN.id },
            ],
            chapters: vec![
                chapter(
                    "change-key",
                    "Change the key",
                    "Governance proposes a new network key, which has to wait 14,400 blocks before it takes effect.",
                    "The registry refused to apply the key early and applied it after the wait. The public saw the proposal and the change, but not the early attempt, which was never sent.",
                    &[1, 2, 3],
                ),
                chapter(
                    "enroll",
                    "Enroll",
                    "Alice enrolls under the new key.",
                    "The registry accepted Alice's entry under the new key. The public saw her account lock 0.1 ETH, but not her email or the attributes in her entry.",
                    &[4, 5],
                ),
                chapter(
                    "veto",
                    "Veto",
                    "Governance proposes a second key change, and the guardian cancels it.",
                    "The guardian cancelled the change before it took effect, so the MPC network keeps its current key. The public saw both the proposal and the cancellation.",
                    &[6, 7],
                ),
            ],
        }
    }

    /// Every recorded scenario.
    pub fn all() -> [Self; 4] {
        [
            Self::age_check(),
            Self::two_relying_parties(),
            Self::unstake(),
            Self::key_rotation(),
        ]
    }
}

const ALICE_EMAIL: &str = "alice@example.com";
const CAROL_EMAIL: &str = "carol@example.com";

/// One step a party takes once the contracts are deployed.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
pub enum Move<'a> {
    /// The holder `actor` asks the MPC network for the enrollment tag of `email`.
    Evaluate { actor: &'a str, email: &'a str },
    /// The holder `actor` enrolls with its last tag and locks the deposit.
    Enroll { actor: &'a str },
    /// The relying party `to` asks the holder `actor` for the age check, and the holder
    /// proves it off the chain.
    Prove { actor: &'a str, to: &'a str },
    /// The relying party `actor` submits the last proof it received.
    Submit { actor: &'a str },
    /// `actor` asks for `holder`'s deposit back.
    Unstake { actor: &'a str, holder: &'a str },
    /// Governance proposes the key of a new MPC network.
    Propose { actor: &'a str },
    /// Governance puts the proposed key into effect, `wait` blocks from now.
    Finalize { actor: &'a str, wait: u64 },
    /// The guardian cancels the proposed key.
    Veto { actor: &'a str },
}
