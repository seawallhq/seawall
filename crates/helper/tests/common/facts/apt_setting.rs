//! The cases of `apt_setting`, declared only.

use protocol::facts::Fact;

use super::FactCases;

pub fn cases() -> Vec<FactCases> {
    vec![FactCases::declared(
        Fact::AptSetting,
        "allow_unauthenticated",
    )]
}
