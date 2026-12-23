//! The cases of `approver_keys`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

pub fn cases() -> Vec<FactCases> {
    let mut cases = FactCases::new(
        Fact::ApproverKeys,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    cases.refuse(&["extra"], "approver_keys takes no argument");
    cases.accept(&[]);
    vec![cases]
}
