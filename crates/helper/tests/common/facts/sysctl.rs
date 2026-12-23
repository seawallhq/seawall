//! The cases of `sysctl` and `sysctl_persisted`, declared only.

use protocol::facts::Fact;

use super::FactCases;

pub fn cases() -> Vec<FactCases> {
    vec![
        FactCases::declared(Fact::Sysctl, "net.ipv4.ip_forward"),
        FactCases::declared(Fact::SysctlPersisted, "net.ipv4.ip_forward"),
    ]
}
