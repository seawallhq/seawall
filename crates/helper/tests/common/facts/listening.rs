//! The cases of `listening`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

const PORT: &str = "the port is not valid";

pub fn cases() -> Vec<FactCases> {
    let mut cases = FactCases::new(
        Fact::Listening,
        Counts {
            refused: 14,
            accepted: 3,
            refused_in_batch: 12,
            unknown_ids: 0,
        },
    );
    cases.refuse(&[], "listening takes one port");
    cases.refuse(&["0"], PORT);
    cases.refuse(&["65536"], PORT);
    cases.refuse_metas(&["22"], 0, PORT);
    for port in ["1", "22", "65535"] {
        cases.accept(&[port]);
    }
    vec![cases]
}
