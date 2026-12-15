//! The relayer resends a batch that is already on chain; `publishBatch` refuses it
//! with `PriorStateMismatch`, so no signature counts twice.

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
async fn batch_replay_refused() {
    let scenario = Scenario {
        name: "petition_batch_replay_refused",
        source: "tests/petition_batch_replay_refused.rs",
        title: "A resent batch of signatures is refused",
        summary: "Six enrolled people sign a petition and a relayer posts their six signatures in one transaction. When the relayer tries to post the same batch again, the petition contract refuses it, so the six signatures count once.",
        simplifications: &[WALLET_SIMULATES],
        terms: &[
            "class",
            "credential issuer",
            "relayer",
            "proof",
            "blob",
            "petition contract",
        ],
        chapters: &[
            OPEN_AND_SIGN,
            ChapterCopy {
                id: "post",
                title: "Post twice",
                preview: "The relayer posts the six signatures, then tries to post the same batch a second time.",
                recap: "The petition contract refused the copy, so each signature counts once. Anyone can count three signatures in each class from the first batch, and no one can tell which person made which.",
            },
        ],
    };
    let mut stage = Stage::open(scenario, [3, 3]).await;
    stage.sign_all().await;
    stage.publish().await;
    stage.replay_batch().await;
    stage.finish();
}
