//! The cases of `mount` and `mount_persisted`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

const MOUNT_ID: &str = "the mount id is not valid";

pub fn cases() -> Vec<FactCases> {
    [Fact::Mount, Fact::MountPersisted].map(mount).into()
}

fn mount(fact: Fact) -> FactCases {
    let mut cases = FactCases::new(
        fact,
        Counts {
            refused: 19,
            accepted: 7,
            refused_in_batch: 14,
            unknown_ids: 3,
        },
    );
    let takes = format!("{} takes one mount id", fact.name());
    cases.refuse(&[], &takes);
    cases.refuse(&["tmp", "nodev"], &takes);
    let longest = "a".repeat(64);
    let too_long = "a".repeat(65);
    for id in ["boot", "var_lib", &longest, "/tmp", "var-log", &too_long] {
        cases.refuse(&[id], MOUNT_ID);
    }
    cases.refuse_metas(&["tmp"], 0, MOUNT_ID);
    for (id, _) in protocol::tables::MOUNT_POINTS {
        cases.accept(&[id]);
    }
    cases
}
