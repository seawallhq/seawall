//! The cases of `kmod`.

use protocol::facts::Fact;

use super::super::METAS;
use super::{Counts, FactCases};

const MODULE: &str = "the module name is not valid";

pub fn cases() -> Vec<FactCases> {
    let mut cases = FactCases::new(
        Fact::Kmod,
        Counts {
            refused: 16,
            accepted: 4,
            refused_in_batch: 14,
            unknown_ids: 0,
        },
    );
    cases.refuse(&[], "kmod takes one module name");
    cases.refuse(&["sctp", "extra"], "kmod takes one module name");
    for word in ["SCTP", "a.b", "a/b", &"a".repeat(57)] {
        cases.refuse(&[word], MODULE);
    }
    // A leading - is left out: a module name can start with it, and `modprobe` gets it after `--`.
    for meta in METAS.into_iter().flatten() {
        cases.refuse(&[&format!("sctp{meta}")], MODULE);
    }
    for name in ["a", "usb-storage", "-9_", &"a".repeat(56)] {
        cases.accept(&[name]);
    }
    vec![cases]
}
