//! The relayer sends its batch after `closeAtBlock`; `publishBatch` refuses it with
//! `InvalidState`, so signatures cannot be added once signing has closed.

mod anvil_harness;
mod petition;
mod trace;

use petition::Stage;
use trace::{
    ChapterCopy,
    OPEN_AND_SIGN,
    Scenario,
    WALLET_SIMULATES,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_batch_refused() {
    let scenario = Scenario {
        name: "petition_late_batch_refused",
        source: "tests/petition_late_batch_refused.rs",
        title: "Signatures posted after the deadline are refused",
        summary: "Six enrolled people sign a petition, but the relayer tries to post their signatures only after the signing period has ended. The petition contract refuses the batch, so none of the six signatures count.",
        simplifications: &[WALLET_SIMULATES],
        terms: &["class", "credential issuer", "relayer", "petition contract"],
        chapters: &[
            OPEN_AND_SIGN,
            ChapterCopy {
                id: "post",
                title: "Post too late",
                preview: "The signing period ends before the relayer posts the six signatures.",
                recap: "The petition contract refused the late batch, so none of the six signatures count. The call was never sent, so the public and the credential issuer saw no signature; only the relayer still holds them.",
            },
        ],
    };
    let mut stage = Stage::open(scenario, [3, 3]).await;
    stage.sign_all().await;
    stage.mine_to(stage.close_at_block).await;
    stage.publish_late().await;
    stage.finish();
}
