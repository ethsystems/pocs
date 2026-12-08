//! Parses and checks every committed trace in `traces/`, without a chain or a prover.
mod trace;

use std::fs;
use zone_core::primitives::hash::ZoneId;

#[test]
fn committed_traces_check() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../traces");
    let mut checked = 0;
    for entry in fs::read_dir(dir).expect("traces/") {
        let path = entry.expect("entry").path();
        let text = fs::read_to_string(&path).expect("read trace");
        let t = trace_recorder::parse(&text).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let zones: Vec<ZoneId> = t
            .steps
            .iter()
            .flat_map(|s| &s.artifacts)
            .filter_map(|a| match a {
                trace_recorder::Artifact::Note(n) => n.sealed.as_ref()?.context.as_ref(),
                _ => None,
            })
            .filter_map(|c| (**c).try_into().ok())
            .collect();
        trace_recorder::check_notes(&t, |d, k, s| trace::open_sealed(&zones, d, k, s))
            .unwrap_or_else(|e| panic!("{path:?}: {e}"));
        checked += 1;
    }
    assert_eq!(checked, 3, "three committed traces");
}
