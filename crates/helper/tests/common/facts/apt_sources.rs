//! The cases of `apt_sources`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

pub fn cases() -> Vec<FactCases> {
    let mut cases = FactCases::new(
        Fact::AptSources,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    cases.refuse(&["extra"], "apt_sources takes no argument");
    cases.accept(&[]);
    vec![cases]
}
