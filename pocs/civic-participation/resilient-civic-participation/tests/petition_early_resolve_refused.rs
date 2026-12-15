//! The resolver calls `resolve` inside the dispute window; the registry refuses it
//! with `TooEarly`, then accepts the same proof once the window has ended.

mod anvil_harness;
mod petition;
mod trace;

use petition::Stage;
use trace::{
    ALL_TERMS,
    ChapterCopy,
    OPEN_AND_SIGN,
    RESOLVER_COPY,
    Scenario,
    WALLET_SIMULATES,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn early_resolve_refused() {
    let scenario = Scenario {
        name: "petition_early_resolve_refused",
        source: "tests/petition_early_resolve_refused.rs",
        title: "Settling a petition early is refused",
        summary: "Six enrolled people sign a petition with a target of three signatures in each of classes 826 and 840. The resolver's attempt to settle it during the dispute window is refused; after the window it settles the same result and collects the 1,000 mUSDC bounty.",
        simplifications: &[WALLET_SIMULATES, RESOLVER_COPY],
        terms: ALL_TERMS,
        chapters: &[
            OPEN_AND_SIGN,
            ChapterCopy {
                id: "post-and-settle",
                title: "Post and settle",
                preview: "The relayer puts all six signatures on the chain in one transaction. The resolver then tries to settle the petition before the dispute window ends, and again after it.",
                recap: "Anyone can count three signatures in each class, and no one can tell which person made which; the credential issuer can tell only that everyone it enrolled signed. The early attempt was refused and the bounty stayed locked; after the window, both classes reached their targets, so the petition succeeded and the resolver received the 1,000 mUSDC bounty.",
            },
        ],
    };
    let mut stage = Stage::open(scenario, [3, 3]).await;
    stage.sign_all().await;
    stage.publish().await;
    stage.mine_to(stage.dispute_window_opens()).await;
    let resolution = stage.prove_resolution();
    stage.resolve_early(&resolution).await;
    stage.mine_to(stage.resolution_opens()).await;
    stage.resolve(&resolution).await;
    stage.finish();
}
