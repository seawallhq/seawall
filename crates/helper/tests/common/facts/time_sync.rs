//! The cases of `time_sync`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

pub fn cases() -> Vec<FactCases> {
    let mut cases = FactCases::new(
        Fact::TimeSync,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    cases.refuse(&["x"], "time_sync takes no argument");
    cases.accept(&[]);
    vec![cases]
}
