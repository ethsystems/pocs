//! The fund a recorded story drives: the transfer agent and the three
//! investors, with fixed keys so a trace's header prints the keys that open
//! its notes, the seeded generator every other secret comes from, and the chain
//! as the run has seen it, folded from the receipts of the calls it sent.

use alloy_primitives::{
    Address as AlloyAddress,
    B256,
    Bytes,
    Log,
    U256,
};
use alloy_sol_types::SolEvent;
use ark_bn254::Fr;
use ark_ff::PrimeField;
use rand::{
    CryptoRng,
    SeedableRng,
    rngs::ChaCha20Rng,
};
use serde::{
    Deserialize,
    Serialize,
};

use crate::{
    EPOCH_SECONDS,
    S,
    agent::{
        AGENT_ID,
        TransferAgent,
    },
    chain::{
        ChainView,
        Deployment,
        Logged,
        PoolEnv,
        PoolTotals,
        abi::{
            IFundToken,
            IShieldedPool,
        },
        to_address,
    },
    domain::{
        custody::CustodySigner,
        keys::{
            NullifierKey,
            OwnerKeys,
            SpendKey,
            ViewingKey,
            ViewingPubkey,
        },
    },
    wallet::Wallet,
};

/// Seeds every salt, padding value, register key and sealing key, so a run
/// that plays the same moves after the same setup builds the same notes and
/// public inputs, and a recorded proof still fits.
const SEED: u64 = 0x5eed;

/// Noon UTC on 2026-01-01, the chain's first block. Every later block is one
/// second after the one before, unless a move sets the clock.
pub const START_TIMESTAMP: u64 = 1_767_268_800;

/// A party with fixed keys, so the header prints the keys that open its notes.
/// Traces sync to a public repo: these keys are throwaway and protect nothing
/// else. Every value is a valid secp256k1 scalar; `nk` is reduced into BN254.
pub struct Fixed {
    pub id: &'static str,
    pub label: &'static str,
    /// The investor ID the agent assigns at onboarding.
    pub investor_id: &'static str,
    spend: [u8; 32],
    nk: [u8; 32],
    pub(crate) view: [u8; 32],
}

pub const ALICE: Fixed = Fixed {
    id: "alice",
    label: "Alice",
    investor_id: "INV-ALICE",
    spend: [0x11; 32],
    nk: [0x12; 32],
    view: [0x13; 32],
};

pub const BOB: Fixed = Fixed {
    id: "bob",
    label: "Bob",
    investor_id: "INV-BOB",
    spend: [0x21; 32],
    nk: [0x22; 32],
    view: [0x23; 32],
};

pub const CAROL: Fixed = Fixed {
    id: "carol",
    label: "Carol",
    investor_id: "INV-CAROL",
    spend: [0x31; 32],
    nk: [0x32; 32],
    view: [0x33; 32],
};

/// `Fund::investors` is in this order.
pub const INVESTORS: [&Fixed; 3] = [&ALICE, &BOB, &CAROL];

pub const AGENT_KEYS: Fixed = Fixed {
    id: "agent",
    label: "Transfer agent",
    investor_id: AGENT_ID,
    spend: [0x41; 32],
    nk: [0x42; 32],
    view: [0x43; 32],
};

const CLAIM_KEY: [u8; 32] = [0x44; 32];

impl Fixed {
    fn keys(&self) -> OwnerKeys {
        OwnerKeys {
            spend: SpendKey::from_secret(&self.spend).expect("a valid secp256k1 scalar"),
            nk: NullifierKey(Fr::from_be_bytes_mod_order(&self.nk)),
            view: ViewingKey::from_secret(&self.view).expect("a valid secp256k1 scalar"),
        }
    }

    pub fn investor(&self) -> Investor {
        let (signer, keys) = self.keys().split();
        Investor {
            id: self.investor_id.to_string(),
            jurisdiction: "J1".to_string(),
            signer: CustodySigner::owner(signer),
            wallet: Wallet::new(keys),
        }
    }
}

/// An investor: its pseudonymous ID and jurisdiction, its custody signer,
/// which alone holds `sk`, and its wallet.
pub struct Investor {
    pub id: String,
    pub jurisdiction: String,
    pub signer: CustodySigner,
    pub wallet: Wallet,
}

impl Investor {
    pub fn new(id: &str, rng: &mut impl CryptoRng) -> Self {
        let (signer, keys) = OwnerKeys::random(rng).split();
        Self {
            id: id.to_string(),
            jurisdiction: "J1".to_string(),
            signer: CustodySigner::owner(signer),
            wallet: Wallet::new(keys),
        }
    }

    /// Verification and a signed registration (SPEC, Onboarding, steps 1
    /// and 2): the investor sends `pk`, `nk` and `vpk`, its custody signer
    /// having signed them with `nk`'s hash in place of `nk`; `sk` and `vk`
    /// stay with it.
    pub fn register_with(&self, agent: &mut TransferAgent, env: &PoolEnv) -> Fr {
        // All off-chain; the agent attests the owner value afterwards. The
        // agent's KYC (step 1) only records the investor's jurisdiction under
        // its pseudonymous ID: the agent refuses a registration from an ID not
        // recorded, and the per-jurisdiction caps count investors by it.
        agent
            .verify_investor(&self.id, &self.jurisdiction)
            .expect("a valid investor ID");
        // The wallet, which holds `pk`, `nk` and `vk` but not `sk`, builds the
        // registration: chain ID, pool, the investor ID the agent assigned,
        // `pk`, `nk`'s hash and `vpk`.
        let registration = self.wallet.registration(env, &self.id);
        // The custody signer rebuilds the registration's digest from its fields
        // and signs it, refusing one for any `pk` but its own. The signature shows
        // the investor controls `sk`, and binds the `nk` and `vpk` it registers,
        // for this investor ID, chain and pool only. The signer never sees `nk`.
        let signature = self
            .signer
            .sign_registration(&registration)
            .expect("a registration of its own key");
        // The wallet sends `nk` to the agent alongside. The agent checks the
        // registration and that `nk` hashes to what was signed, then computes
        // the owner value itself and records it against the investor ID (step 2).
        agent
            .onboard(
                &self.id,
                env,
                &registration,
                &signature,
                &self.wallet.keys.nk,
            )
            .expect("a registration signed for this pool")
    }

    pub fn owner(&self) -> Fr {
        self.wallet.owner()
    }

    pub fn vpk(&self) -> ViewingPubkey {
        self.wallet.vpk()
    }
}

/// The transfer agent with fixed keys for its own owner value and its claims.
/// Its register key, checkpoint salt key and padding keys come from `rng`:
/// the trace records the register feed's copies opened, and no note reaches
/// the padding.
fn fixed_agent(rng: &mut ChaCha20Rng) -> TransferAgent {
    let (signer, keys) = AGENT_KEYS.keys().split();
    let mut agent = TransferAgent::with_keys(
        signer,
        SpendKey::from_secret(&CLAIM_KEY).expect("a valid secp256k1 scalar"),
        rng,
    );
    // `with_keys` draws the agent's `nk` and viewing key; the fixed ones go in
    // before any owner value is computed.
    agent.wallet = Wallet::new(keys);
    agent
}

/// The deployed contracts and the accounts that send to them.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Deployed {
    #[serde(flatten)]
    pub contracts: Deployment,
    /// The transfer agent's address, which is also the issuer's and the one
    /// that deployed the stack.
    pub agent: AlloyAddress,
    /// Sends every transfer and pays its gas.
    pub relayer: AlloyAddress,
    /// Whether the pool checks proofs with accepting mock verifiers.
    pub mock_proofs: bool,
}

/// A mined, successful transaction, with its calldata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub tx_hash: B256,
    pub block_number: u64,
    pub gas_used: u64,
    pub from: AlloyAddress,
    pub to: AlloyAddress,
    pub input: Bytes,
    pub logs: Vec<Log>,
}

/// The latest block, as the run counts it.
#[derive(Debug, Clone, Copy)]
struct Head {
    number: u64,
    timestamp: u64,
}

/// The chain as the run has seen it: every log of the transactions it sent,
/// and the latest block. The pool's and the token's counters are folded from
/// the logs, so nothing is read back from a node.
pub struct Ledger {
    pub deployed: Deployed,
    logs: Vec<Logged>,
    head: Head,
}

impl Ledger {
    fn new(deployed: Deployed) -> Self {
        Self {
            deployed,
            logs: Vec::new(),
            head: Head {
                number: 0,
                timestamp: START_TIMESTAMP,
            },
        }
    }

    /// Folds in a mined transaction. Blocks come one second apart.
    pub fn land(&mut self, receipt: &Receipt) {
        self.logs.extend(receipt.logs.iter().map(|log| Logged {
            log: log.clone(),
            tx: receipt.tx_hash,
        }));
        self.head = Head {
            number: receipt.block_number,
            timestamp: self.head.timestamp + (receipt.block_number - self.head.number),
        };
    }

    /// The chain mines one empty block at `timestamp`.
    pub fn jump(&mut self, timestamp: u64) {
        assert!(timestamp > self.head.timestamp, "the clock moves forward");
        self.head = Head {
            number: self.head.number + 1,
            timestamp,
        };
    }

    pub fn block(&self) -> u64 {
        self.head.number
    }

    pub fn timestamp(&self) -> u64 {
        self.head.timestamp
    }

    pub fn view(&self) -> ChainView {
        ChainView::from_logs(&self.deployed.contracts, &self.logs)
            .expect("the run's own logs decode")
    }

    /// The pool's environment, with the register key and claim key the agent
    /// deployed it with. The PoC never rotates either, nor moves the
    /// registry's generation floor from 0.
    pub fn env(&self, agent: &TransferAgent) -> PoolEnv {
        let d = &self.deployed.contracts;
        PoolEnv {
            chain_id: d.chain_id,
            pool: to_address(d.pool),
            token: to_address(d.token),
            register_key: agent.register_public_key(),
            claim_key_hash: agent.claim_key_hash(),
            min_accepted_generation: 0,
            epoch: self.head.timestamp / EPOCH_SECONDS,
            timestamp: self.head.timestamp,
        }
    }

    /// The fund token balance of `holder`, from its `Transfer` events.
    pub fn balance(&self, holder: AlloyAddress) -> U256 {
        let token = self.deployed.contracts.token;
        let mut balance = U256::ZERO;
        for Logged { log, .. } in &self.logs {
            if log.address != token
                || log.topics().first() != Some(&IFundToken::Transfer::SIGNATURE_HASH)
            {
                continue;
            }
            let e = IFundToken::Transfer::decode_log_data(&log.data)
                .expect("a Transfer event");
            if e.to == holder {
                balance += e.value;
            }
            if e.from == holder {
                balance -= e.value;
            }
        }
        balance
    }

    /// `U`, `B` and `m` as the pool computes them: `U` from its deposits and
    /// withdrawals, `B` its share balance, `m = floor(B * S / U)`. `U` stays
    /// above 0 once the seed is in; before, `m` is its initial `S`.
    pub fn totals(&self) -> PoolTotals {
        let pool = self.deployed.contracts.pool;
        let mut units = 0u128;
        for Logged { log, .. } in &self.logs {
            if log.address != pool {
                continue;
            }
            match log.topics().first() {
                Some(t) if *t == IShieldedPool::Deposit::SIGNATURE_HASH => {
                    units += u128::from(
                        IShieldedPool::Deposit::decode_log_data(&log.data)
                            .expect("a Deposit event")
                            .units,
                    );
                }
                Some(t) if *t == IShieldedPool::Withdraw::SIGNATURE_HASH => {
                    units -= u128::from(
                        IShieldedPool::Withdraw::decode_log_data(&log.data)
                            .expect("a Withdraw event")
                            .units,
                    );
                }
                _ => {}
            }
        }
        let balance = self.balance(pool);
        let s = U256::from(S);
        PoolTotals {
            units,
            balance,
            multiplier: if units == 0 {
                s
            } else {
                balance * s / U256::from(units)
            },
        }
    }
}

/// The fund: the agent, the investors, the generator every fresh secret comes
/// from, and the chain. The shell is the only writer.
pub struct Fund {
    pub agent: TransferAgent,
    pub investors: [Investor; 3],
    pub rng: ChaCha20Rng,
    pub chain: Ledger,
}

impl Fund {
    /// The agent `new` builds, for the shell to deploy the pool with its
    /// register key and claim key hash.
    pub fn agent() -> TransferAgent {
        fixed_agent(&mut ChaCha20Rng::seed_from_u64(SEED))
    }

    pub fn new(deployed: Deployed) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(SEED);
        Self {
            agent: fixed_agent(&mut rng),
            investors: INVESTORS.map(Fixed::investor),
            rng,
            chain: Ledger::new(deployed),
        }
    }

    pub fn env(&self) -> PoolEnv {
        self.chain.env(&self.agent)
    }

    pub fn view(&self) -> ChainView {
        self.chain.view()
    }

    /// Brings every party up to the chain: the agent reads the register feed,
    /// and each investor's wallet scans the recipient payloads.
    pub fn sync(&mut self) -> (ChainView, PoolEnv) {
        let view = self.view();
        self.agent.read_feed(&view).expect("read the feed");
        for investor in &mut self.investors {
            investor.wallet.scan(&view);
        }
        (view, self.env())
    }

    /// The agent's public holders that hold shares now.
    pub fn holding_publicly(&self) -> Vec<crate::types::Address> {
        self.agent
            .public_holders
            .keys()
            .filter(|a| {
                self.chain.balance(AlloyAddress::from_slice(a.as_ref())) > U256::ZERO
            })
            .copied()
            .collect()
    }
}
