//! The cases of `kernel_cmdline`, declared only.

use protocol::facts::Fact;

use super::FactCases;

pub fn cases() -> Vec<FactCases> {
    vec![FactCases::declared(Fact::KernelCmdline, "audit")]
}
