//! The cases of `kernel_cmdline`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

const PARAMETER: &str = "the boot parameter is not valid";

pub fn cases() -> Vec<FactCases> {
    let mut cases = FactCases::new(
        Fact::KernelCmdline,
        Counts {
            refused: 17,
            accepted: 4,
            refused_in_batch: 14,
            unknown_ids: 1,
        },
    );
    cases.refuse(&[], "kernel_cmdline takes one boot parameter");
    cases.refuse(
        &["audit", "extra"],
        "kernel_cmdline takes one boot parameter",
    );
    for word in ["root", "Audit", "audit-backlog-limit", "audit=1"] {
        cases.refuse(&[word], PARAMETER);
    }
    cases.refuse_metas(&["audit"], 0, PARAMETER);
    for parameter in protocol::tables::CMDLINE_PARAMS {
        cases.accept(&[parameter]);
    }
    vec![cases]
}
