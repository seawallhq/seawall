//! The cases of `mount` and `mount_persisted`, declared only.

use protocol::facts::Fact;

use super::FactCases;

pub fn cases() -> Vec<FactCases> {
    vec![
        FactCases::declared(Fact::Mount, "tmp"),
        FactCases::declared(Fact::MountPersisted, "tmp"),
    ]
}
