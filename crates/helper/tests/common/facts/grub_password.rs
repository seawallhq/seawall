//! The cases of `grub_password`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

pub fn cases() -> Vec<FactCases> {
    let mut cases = FactCases::new(
        Fact::GrubPassword,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    cases.refuse(&["x"], "grub_password takes no argument");
    cases.accept(&[]);
    vec![cases]
}
