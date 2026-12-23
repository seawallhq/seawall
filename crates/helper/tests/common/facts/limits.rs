//! The cases of `limits`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

const ITEM: &str = "the limit item is not valid";

pub fn cases() -> Vec<FactCases> {
    let mut cases = FactCases::new(
        Fact::Limits,
        Counts {
            refused: 17,
            accepted: 4,
            refused_in_batch: 15,
            unknown_ids: 0,
        },
    );
    cases.refuse(&[], "limits takes one limit item");
    cases.refuse(&["core", "extra"], "limits takes one limit item");
    for item in ["c", "abcdefghijklmnopq", "Core", "c0re"] {
        cases.refuse(&[item], ITEM);
    }
    cases.refuse_metas(&["core"], 0, ITEM);
    for item in ["as", "core", "maxsyslogins", "abcdefghijklmnop"] {
        cases.accept(&[item]);
    }
    vec![cases]
}
