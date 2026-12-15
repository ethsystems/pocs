use std::{
    fs,
    path::Path,
};

/// Every committed trace passes `check`, which runs the opener the wasm build ships,
/// so that opener opens what each PoC sealed natively.
#[test]
fn every_committed_trace_checks() {
    let pocs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../pocs");
    let mut dirs = vec![pocs];
    let mut checked = 0;
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "jsonl")
                && dir.ends_with("traces")
            {
                let text = fs::read_to_string(&path).unwrap();
                trace_consumer::check(&text)
                    .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                checked += 1;
            }
        }
    }
    assert!(checked > 0, "no committed traces");
}
