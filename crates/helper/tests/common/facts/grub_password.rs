//! The cases of `grub_password`, declared only.

use protocol::facts::Fact;

use super::FactCases;

pub fn cases() -> Vec<FactCases> {
    vec![FactCases::declared(Fact::GrubPassword, "x")]
}
