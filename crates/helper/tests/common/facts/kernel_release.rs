//! The cases of `kernel_release`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

pub fn cases() -> Vec<FactCases> {
    let mut cases = FactCases::new(
        Fact::KernelRelease,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    cases.refuse(&["x"], "kernel_release takes no argument");
    cases.accept(&[]);
    vec![cases]
}
