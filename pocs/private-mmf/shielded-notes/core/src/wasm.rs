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
use serde_json::Value;
use trace_recorder::Step;
use wasm_bindgen::prelude::*;

use crate::{
    circuit,
    fund::Receipt,
    ports::prover::Circuit,
    run::{
        Call,
        Next,
        Run,
    },
    scenario::Move,
};

/// A recorded story played again in wasm, from the end of its seed.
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
    /// The chain's clock moves to `timestamp`, with a block mined there.
    Time {
        timestamp: u64,
    },
    /// Prove `circuit` over `inputs`, the input map for noir_js. `public_inputs` match
    /// a recorded proof the shell may reuse.
    Prove {
        circuit: &'static str,
        inputs: Value,
        public_inputs: Vec<String>,
    },
    Send(Call),
    /// The move's recorded step, or none for a move that only moves the clock: the
    /// move is done.
    Step(Option<&'a Step<'static>>),
}

impl<'a> Action<'a> {
    fn of(run: &'a Run, next: Next) -> Result<Self, JsError> {
        Ok(match next {
            Next::Time(timestamp) => Self::Time { timestamp },
            Next::Prove(request) => Self::Prove {
                circuit: match request.circuit() {
                    Circuit::Deposit => "deposit",
                    Circuit::Transfer => "transfer",
                    Circuit::Withdraw => "withdraw",
                },
                inputs: serde_json::to_value(circuit::inputs(&request)?)?,
                public_inputs: request
                    .public_inputs()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            },
            Next::Send(call) => Self::Send(call),
            Next::Step => Self::Step(Some(run.last_step())),
        })
    }

    fn asks(&self) -> Asked {
        match self {
            Self::Time { .. } => Asked::Time,
            Self::Prove { .. } => Asked::Proof,
            Self::Send(call) => Asked::Receipt {
                data: call.data.clone(),
            },
            Self::Step(_) => Asked::Nothing,
        }
    }
}

/// What the last action asked the shell for.
enum Asked {
    Nothing,
    Time,
    Proof,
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

/// `value` with its field `from` named `to`. The runner names a move's value `amount`;
/// this kit's moves name it `units`.
fn renamed(mut value: Value, from: &str, to: &str) -> Value {
    if let Some(map) = value.as_object_mut()
        && let Some(field) = map.remove(from)
    {
        map.insert(to.into(), field);
    }
    value
}

#[wasm_bindgen(js_class = Run)]
impl JsRun {
    /// Resumes `recorded`, a committed trace, after its seed, on a chain loaded
    /// with that story's exported state. `deployment` is
    /// `exports/deployment.json`: the contracts, the agent's and the relayer's
    /// addresses, and whether the pool checks mock proofs.
    #[wasm_bindgen(constructor)]
    pub fn new(recorded: &str, deployment: &str) -> Result<JsRun, JsError> {
        Ok(Self {
            run: Run::resume(recorded, serde_json::from_str(deployment)?)?,
            asked: Asked::Nothing,
        })
    }

    /// The story's moves after the seed, e.g.
    /// `[{"action":"next_day"},{"action":"onboard"},...,{"action":"pay","actor":"alice","to":"carol","amount":30000000}]`,
    /// with amounts in base units. `editable` marks a move whose amount a reader may
    /// change, and `unit` its smallest step in display units.
    pub fn moves(&self) -> String {
        let moves: Vec<Value> = self
            .run
            .scenario()
            .moves()
            .iter()
            .map(|play| {
                let mut value = renamed(
                    serde_json::to_value(play).expect("moves serialize"),
                    "units",
                    "amount",
                );
                if play.editable() {
                    value["editable"] = true.into();
                    // The smallest step, in display units: six decimals of a unit.
                    value["unit"] = "0.000001".into();
                }
                value
            })
            .collect();
        serde_json::to_string(&moves).expect("moves serialize")
    }

    /// Starts one move, in the shape `moves` returns, and returns its first action.
    pub fn prepare(&mut self, step: &str) -> Result<String, JsError> {
        let mut step: Value = serde_json::from_str(step)?;
        if let Some(fields) = step.as_object_mut() {
            fields.remove("editable");
            fields.remove("unit");
        }
        let play: Move = serde_json::from_value(renamed(step, "amount", "units"))?;
        let next = self.run.prepare(&play)?;
        let action = Action::of(&self.run, next)?;
        self.asked = action.asks();
        Ok(serde_json::to_string(&action)?)
    }

    /// Takes the last action's result and returns the next action. A proof the circuit
    /// refuses records the move as refused.
    pub fn next(&mut self, result: &str) -> Result<String, JsError> {
        let next = match std::mem::replace(&mut self.asked, Asked::Nothing) {
            Asked::Nothing => return Err(JsError::new("no action waits for a result")),
            Asked::Time => return Ok(serde_json::to_string(&Action::Step(None))?),
            Asked::Proof => match serde_json::from_str(result)? {
                Proved::Proof(proof) => Next::Send(self.run.call(&proof, None)?),
                Proved::Unprovable(error) => self.run.refused(error.as_bytes())?,
            },
            Asked::Receipt { data } => match serde_json::from_str(result)? {
                Sent::Receipt(rpc) => self.run.landed(rpc.into_receipt(data)?)?,
                Sent::Revert(revert) => {
                    return Err(JsError::new(&format!("the call was refused: {revert}")));
                }
            },
        };
        let action = Action::of(&self.run, next)?;
        self.asked = action.asks();
        Ok(serde_json::to_string(&action)?)
    }
}
