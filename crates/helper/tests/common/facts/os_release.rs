//! The cases of `os_release`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

pub fn cases() -> Vec<FactCases> {
    let mut cases = FactCases::new(
        Fact::OsRelease,
        Counts {
            refused: 12,
            accepted: 1,
            refused_in_batch: 10,
            unknown_ids: 0,
        },
    );
    cases.refuse(&["extra"], "os_release takes no argument");
    cases.refuse_metas(&["x"], 0, "os_release takes no argument");
    cases.accept(&[]);
    vec![cases]
}
