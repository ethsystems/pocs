//! A petition whose class 826 target is four signatures gets three; the resolution
//! SNARK proves `b = false`, and the resolver is still paid for settling it.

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
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn misses_class_target() {
    let scenario = Scenario {
        name: "petition_misses_class_target",
        source: "tests/petition_misses_class_target.rs",
        title: "A petition that misses one class target fails",
        summary: "Six enrolled people sign a petition that needs four signatures in class 826 and three in class 840, and each class gets three. After the dispute window the resolver proves that class 826 fell short, so the petition fails, and collects the 1,000 mUSDC bounty for settling it.",
        simplifications: &[RESOLVER_COPY],
        terms: ALL_TERMS,
        chapters: &[
            OPEN_AND_SIGN,
            ChapterCopy {
                id: "post-and-settle",
                title: "Post and settle",
                preview: "The relayer puts all six signatures on the chain in one transaction, and after the dispute window the resolver settles the result.",
                recap: "Anyone can count three signatures in each class, and no one can tell which person made which; the credential issuer can tell only that everyone it enrolled signed. Class 826 fell short of its target, so the petition failed, and the resolver still received the 1,000 mUSDC bounty for settling it.",
            },
        ],
    };
    let mut stage = Stage::open(scenario, [4, 3]).await;
    stage.sign_all().await;
    stage.publish().await;
    stage.mine_to(stage.resolution_opens()).await;
    let resolution = stage.prove_resolution();
    stage.resolve(&resolution).await;
    stage.finish();
}
