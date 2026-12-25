//! The cases of `banner`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

const BANNER_ID: &str = "the banner id is not valid";

pub fn cases() -> Vec<FactCases> {
    let mut cases = FactCases::new(
        Fact::Banner,
        Counts {
            refused: 17,
            accepted: 3,
            refused_in_batch: 14,
            unknown_ids: 1,
        },
    );
    cases.refuse(&[], "banner takes one banner id");
    cases.refuse(&["issue", "extra"], "banner takes one banner id");
    for word in ["issue_d", "Issue", "/etc/issue", "issue.net"] {
        cases.refuse(&[word], BANNER_ID);
    }
    cases.refuse_metas(&["issue"], 0, BANNER_ID);
    for (id, _) in protocol::tables::BANNERS {
        cases.accept(&[id]);
    }
    vec![cases]
}
