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
    circuit::ProverInput,
    run::{
        Call,
        Prepared,
        Receipt,
        Run,
        TeeRequest,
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
        inputs: ProverInput,
        public_inputs: Vec<B256>,
    },
    /// A call on `chain`. With `gas` it goes out unestimated, so a revert is mined.
    Send(Call),
    /// A request for the TEE, which the kit's mock TEE answers in here.
    Service {
        name: &'static str,
        request: TeeRequest,
    },
    /// Both chains' clocks move to `timestamp`, with a block mined on each.
    Time { timestamp: u64 },
    /// The move's recorded step, or none for a move that records nothing: the move is
    /// done.
    Step(Option<&'a Step<'static>>),
}

impl Action<'_> {
    fn asks(&self) -> Asked {
        match self {
            Self::Prove { .. } => Asked::Proof,
            Self::Send(call) => Asked::Receipt {
                data: call.data.clone(),
            },
            Self::Service { .. } => Asked::Service,
            Self::Time { .. } => Asked::Time,
            Self::Step(_) => Asked::Nothing,
        }
    }
}

impl From<Prepared> for Action<'_> {
    fn from(prepared: Prepared) -> Self {
        match prepared {
            Prepared::Prove(witness) => Self::Prove {
                circuit: "transfer",
                inputs: (&witness).into(),
                public_inputs: witness.public_inputs().words().to_vec(),
            },
            Prepared::Send(call) => Self::Send(call),
            Prepared::Service(request) => Self::Service {
                name: "tee",
                request,
            },
            Prepared::Warp { timestamp } => Self::Time { timestamp },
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
    Service,
    Time,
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

/// A receipt as `eth_getTransactionReceipt` returns it. A call that was mined and
/// reverted carries `revert`, the raw revert data.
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
    #[serde(default)]
    revert: Option<Bytes>,
}

impl RpcReceipt {
    fn into_receipt(self, input: Bytes) -> Result<Receipt, JsError> {
        if (self.status == U64::from(1)) == self.revert.is_some() {
            return Err(JsError::new(
                "a reverted receipt carries its revert data, and only a reverted one does",
            ));
        }
        Ok(Receipt {
            tx_hash: self.transaction_hash,
            block_number: self.block_number.to(),
            gas_used: self.gas_used.to(),
            from: self.from,
            to: self.to,
            input,
            logs: self.logs,
            revert: self.revert,
        })
    }
}

#[wasm_bindgen(js_class = Run)]
impl JsRun {
    /// Resumes `recorded`, a committed trace, after its setup steps, on two chains
    /// loaded with that scenario's exported state. `deployment` is the JSON object
    /// `{chain_a: {private_utxo, tee_lock}, chain_b: {..}, operator}` in
    /// `exports/deployment.json`.
    #[wasm_bindgen(constructor)]
    pub fn new(recorded: &str, deployment: &str) -> Result<JsRun, JsError> {
        Ok(Self {
            run: Run::resume(recorded, serde_json::from_str(deployment)?)?,
            asked: Asked::Nothing,
        })
    }

    /// The scenario's moves as recorded, e.g. `[{"action":"lock","actor":"alice"}]`.
    /// The swap's amounts are fixed by its agreed terms, so no move has an input.
    pub fn moves(&self) -> String {
        serde_json::to_string(self.run.scenario().moves).expect("moves serialize")
    }

    /// Starts one move, in the shape `moves` returns, and returns its first action.
    pub fn prepare(&mut self, step: &str) -> Result<String, JsError> {
        let step: Move = serde_json::from_str(step)?;
        let action = Action::from(self.run.prepare(&step)?);
        self.asked = action.asks();
        Ok(serde_json::to_string(&action)?)
    }

    /// Takes the last action's result and returns the next action.
    pub fn next(&mut self, result: &str) -> Result<String, JsError> {
        let action = match std::mem::replace(&mut self.asked, Asked::Nothing) {
            Asked::Nothing => return Err(JsError::new("no action waits for a result")),
            Asked::Proof => match serde_json::from_str(result)? {
                Proved::Proof(proof) => Action::Send(self.run.call(&proof)?),
                Proved::Unprovable(error) => return Err(JsError::new(&error)),
            },
            Asked::Receipt { data } => {
                Action::Step(Some(match serde_json::from_str(result)? {
                    Sent::Receipt(rpc) => self.run.landed(&rpc.into_receipt(data)?)?,
                    Sent::Revert(revert) => self.run.refused(&revert)?,
                }))
            }
            Asked::Service => Action::Step(Some(self.run.serve()?)),
            Asked::Time => Action::Step(None),
        };
        self.asked = action.asks();
        Ok(serde_json::to_string(&action)?)
    }
}
