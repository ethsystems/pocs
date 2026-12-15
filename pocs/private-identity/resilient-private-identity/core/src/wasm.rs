//! The wasm runner's exports: one `Run` per play-through, JSON in and out. `prepare`
//! starts a move and returns its first action; `next` takes that action's result and
//! returns the next action, until `{"step":..}` ends the move.

use alloy_primitives::{
    Address,
    B256,
    Bytes,
    Log,
    U64,
    U128,
};
use serde::{
    Deserialize,
    Serialize,
};
use trace_recorder::Step;
use wasm_bindgen::prelude::*;

use crate::{
    circuit::{
        ProverInput,
        Witness,
    },
    run::{
        Call,
        Prepared,
        Receipt,
        Route,
        Run,
    },
    scenario::Move,
};

/// A recorded scenario played again in wasm, from the end of its setup.
#[wasm_bindgen(js_name = Run)]
pub struct JsRun {
    run: Run,
    /// What the last action asked the shell for, which the next result answers.
    asked: Asked,
}

/// What the shell does next.
#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum Action<'a> {
    /// Prove `circuit` over `inputs`, the input map for noir_js. `public_inputs` match
    /// a recorded proof the shell may reuse. With `message`, no transaction carries
    /// the proof: it is handed over off the chain, where the shell may check it first,
    /// as the MPC network's nodes do.
    Prove {
        circuit: &'static str,
        inputs: ProverInput,
        public_inputs: Vec<B256>,
        #[serde(skip_serializing_if = "Option::is_none")]
        message: Option<Route>,
    },
    /// A call, with `value` wei, after `mine` empty blocks.
    Send(Call),
    /// The move's recorded step: the move is done.
    Step(&'a Step<'static>),
    /// The move cannot be played in wasm, for this reason: the shell keeps the
    /// recorded step for it and every later one.
    Replay(String),
}

impl Action<'_> {
    fn prove(witness: &Witness, message: Option<Route>) -> Self {
        Self::Prove {
            circuit: witness.circuit(),
            inputs: witness.inputs(),
            public_inputs: witness.public_inputs(),
            message,
        }
    }

    fn asks(&self) -> Asked {
        match self {
            Self::Prove { message: None, .. } => Asked::Proof,
            Self::Prove {
                message: Some(_), ..
            } => Asked::Presented,
            Self::Send(call) => Asked::Receipt {
                data: call.data.clone(),
            },
            Self::Step(_) | Self::Replay(_) => Asked::Nothing,
        }
    }
}

impl From<Prepared> for Action<'_> {
    fn from(prepared: Prepared) -> Self {
        match prepared {
            Prepared::Prove(witness) => Self::prove(&witness, None),
            Prepared::Present { witness, route } => Self::prove(&witness, Some(route)),
            Prepared::Send(call) => Self::Send(call),
        }
    }
}

/// What the last action asked the shell for.
enum Asked {
    Nothing,
    Proof,
    /// A proof handed over off the chain.
    Presented,
    /// The receipt of the call that carries `data`, which the receipt omits.
    Receipt {
        data: Bytes,
    },
}

/// The shell's result for a `prove`.
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Proved {
    Proof(Bytes),
    /// The prover's error, or the circuit assertion that failed.
    Unprovable(String),
}

/// The shell's result for a `send`.
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Sent {
    Receipt(RpcReceipt),
    /// The raw revert data of a call refused in simulation, so never mined.
    Revert(Bytes),
}

/// A receipt as `eth_getTransactionReceipt` returns it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcReceipt {
    transaction_hash: B256,
    block_number: U64,
    gas_used: U64,
    effective_gas_price: U128,
    from: Address,
    to: Address,
    status: U64,
    logs: Vec<Log>,
}

impl RpcReceipt {
    fn into_receipt(self, input: Bytes) -> Result<Receipt, JsError> {
        if self.status != U64::from(1) {
            return Err(JsError::new("the call was mined and reverted"));
        }
        Ok(Receipt {
            tx_hash: self.transaction_hash,
            block_number: self.block_number.to(),
            gas_used: self.gas_used.to(),
            effective_gas_price: self.effective_gas_price.to(),
            from: self.from,
            to: self.to,
            input,
            logs: self.logs,
        })
    }
}

#[wasm_bindgen(js_class = Run)]
impl JsRun {
    /// Resumes `recorded`, a committed trace, after its setup steps, on a chain loaded
    /// with that scenario's exported state. `deployment` is the JSON object
    /// `{identity_tree, enrollment, identity_verifier, accounts}` in
    /// `exports/deployment.json`.
    #[wasm_bindgen(constructor)]
    pub fn new(recorded: &str, deployment: &str) -> Result<JsRun, JsError> {
        Ok(Self {
            run: Run::resume(recorded, serde_json::from_str(deployment)?)?,
            asked: Asked::Nothing,
        })
    }

    /// The scenario's moves as recorded, e.g.
    /// `[{"action":"evaluate","actor":"alice","email":"alice@example.com"}, ...]`.
    pub fn moves(&self) -> String {
        serde_json::to_string(&self.run.scenario().moves).expect("moves serialize")
    }

    /// Starts one move, in the shape `moves` returns, and returns its first action. A
    /// `finalize` that waits out the timelock replays: its blocks are too many to
    /// mine live.
    pub fn prepare(&mut self, step: &str) -> Result<String, JsError> {
        let step: Move<'_> = serde_json::from_str(step)?;
        let action = match step {
            Move::Finalize { wait, .. } if wait > 0 => {
                Action::Replay(format!("it waits {wait} blocks for the timelock"))
            }
            _ => Action::from(self.run.prepare(&step)?),
        };
        self.asked = action.asks();
        Ok(serde_json::to_string(&action)?)
    }

    /// Takes the last action's result and returns the next action. A request to the
    /// MPC network is answered in here, by the seeded network the run plays.
    pub fn next(&mut self, result: &str) -> Result<String, JsError> {
        let action = match std::mem::replace(&mut self.asked, Asked::Nothing) {
            Asked::Nothing => return Err(JsError::new("no action waits for a result")),
            Asked::Proof => match serde_json::from_str(result)? {
                Proved::Proof(proof) => Action::Send(self.run.call(&proof)?),
                Proved::Unprovable(error) => return Err(JsError::new(&error)),
            },
            Asked::Presented => match serde_json::from_str(result)? {
                Proved::Proof(proof) => Action::Step(self.run.message(&proof)?),
                Proved::Unprovable(error) => return Err(JsError::new(&error)),
            },
            Asked::Receipt { data } => {
                Action::Step(match serde_json::from_str(result)? {
                    Sent::Receipt(rpc) => self.run.landed(&rpc.into_receipt(data)?)?,
                    Sent::Revert(revert) => self.run.refused(&revert)?,
                })
            }
        };
        self.asked = action.asks();
        Ok(serde_json::to_string(&action)?)
    }
}
