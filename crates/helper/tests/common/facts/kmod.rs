//! The cases of `kmod`, declared only.

use protocol::facts::Fact;

use super::FactCases;

pub fn cases() -> Vec<FactCases> {
    vec![FactCases::declared(Fact::Kmod, "usb_storage")]
}
