//! The cases of `time_sync`, declared only.

use protocol::facts::Fact;

use super::FactCases;

pub fn cases() -> Vec<FactCases> {
    vec![FactCases::declared(Fact::TimeSync, "x")]
}
