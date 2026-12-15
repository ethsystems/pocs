//! The wasm runner's exports: one `Run` per play-through, JSON in and out. `prepare`
//! starts a move and returns its first action; `next` takes that action's result and
//! returns the next action, until `{"step":..}` ends the move.

use alloy_primitives::{
    Address,
    B256,
    Bytes,
    Log,
    U64,
};
use serde::{
    Deserialize,
    Serialize,
};
use trace_recorder::Step;
use wasm_bindgen::prelude::*;

use crate::{
    run::{
        Call,
        Handover,
        MoveError,
        Prepared,
        Receipt,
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
    /// a recorded proof the shell may reuse.
    Prove {
        circuit: &'static str,
        inputs: serde_json::Value,
        public_inputs: Vec<B256>,
    },
    Send(Call),
    /// A voucher handed over off the chain.
    Message(Handover),
    /// The move's recorded step: the move is done.
    Step(&'a Step<'static>),
    /// The move cannot be played in wasm, for this reason: the shell keeps the
    /// recorded step for it and every later one.
    Replay(String),
}

impl Action<'_> {
    fn asks(&self) -> Asked {
        match self {
            Self::Prove { .. } => Asked::Proof,
            Self::Send(call) => Asked::Receipt {
                data: call.data.clone(),
            },
            Self::Message(_) => Asked::Delivery,
            Self::Step(_) | Self::Replay(_) => Asked::Nothing,
        }
    }
}

impl From<Prepared> for Action<'_> {
    fn from(prepared: Prepared) -> Self {
        match prepared {
            Prepared::Prove(witness) => Self::Prove {
                circuit: witness.circuit(),
                inputs: witness.inputs(),
                public_inputs: witness.public_inputs(),
            },
            Prepared::Send(call) => Self::Send(call),
            Prepared::Message(handover) => Self::Message(handover),
        }
    }
}

/// What the last action asked the shell for.
enum Asked {
    Nothing,
    Proof,
    /// The receipt of the call that carries `data`, which the receipt omits.
    Receipt {
        data: Bytes,
    },
    Delivery,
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
    /// with that scenario's exported state. `deployment` is the JSON object in
    /// `exports/deployment.json`.
    #[wasm_bindgen(constructor)]
    pub fn new(recorded: &str, deployment: &str) -> Result<JsRun, JsError> {
        Ok(Self {
            run: Run::resume(recorded, serde_json::from_str(deployment)?)?,
            asked: Asked::Nothing,
        })
    }

    /// The scenario's moves as recorded, e.g.
    /// `[{"action":"voucher","actor":"recipient_1"},{"action":"claim","actor":"relay","card":"recipient_1"}]`.
    pub fn moves(&self) -> String {
        serde_json::to_string(self.run.scenario().moves).expect("moves serialize")
    }

    /// Starts one move, in the shape `moves` returns, and returns its first action. The
    /// funder's recovery replays: it sends several calls and moves the clock.
    pub fn prepare(&mut self, step: &str) -> Result<String, JsError> {
        let step: Move<'_> = serde_json::from_str(step)?;
        let action = match self.run.prepare(&step) {
            Err(e @ MoveError::NotLive) => Action::Replay(e.to_string()),
            prepared => Action::from(prepared?),
        };
        self.asked = action.asks();
        Ok(serde_json::to_string(&action)?)
    }

    /// Takes the last action's result and returns the next action. A claim proves
    /// twice, the claim circuit and then the pool-withdraw circuit, before it sends.
    pub fn next(&mut self, result: &str) -> Result<String, JsError> {
        let action = match std::mem::replace(&mut self.asked, Asked::Nothing) {
            Asked::Nothing => return Err(JsError::new("no action waits for a result")),
            Asked::Proof => match serde_json::from_str(result)? {
                Proved::Proof(proof) => Action::from(self.run.call(&proof)?),
                Proved::Unprovable(error) => Action::Step(self.run.unprovable(&error)?),
            },
            Asked::Receipt { data } => {
                Action::Step(match serde_json::from_str(result)? {
                    Sent::Receipt(rpc) => self.run.landed(&rpc.into_receipt(data)?)?,
                    Sent::Revert(revert) => self.run.refused(&revert)?,
                })
            }
            Asked::Delivery => Action::Step(self.run.delivered()?),
        };
        self.asked = action.asks();
        Ok(serde_json::to_string(&action)?)
    }
}
