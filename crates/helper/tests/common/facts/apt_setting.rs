//! The cases of `apt_setting`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

const KEY: &str = "the APT key is not valid";

pub fn cases() -> Vec<FactCases> {
    let mut cases = FactCases::new(
        Fact::AptSetting,
        Counts {
            refused: 17,
            accepted: 4,
            refused_in_batch: 13,
            unknown_ids: 2,
        },
    );
    cases.refuse(&[], "apt_setting takes one APT key");
    cases.refuse(
        &["APT::Get::AllowUnauthenticated", "extra"],
        "apt_setting takes one APT key",
    );
    for word in [
        "Acquire::http::Proxy",
        "apt::get::allowunauthenticated",
        "APT::Get.List",
        "/etc/apt",
    ] {
        cases.refuse(&[word], KEY);
    }
    cases.refuse_metas(&["APT::Get::AllowUnauthenticated"], 0, KEY);
    for (key, _) in protocol::tables::APT_KEYS {
        cases.accept(&[key]);
    }
    vec![cases]
}
