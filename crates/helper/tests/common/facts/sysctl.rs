//! The cases of `sysctl` and `sysctl_persisted`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

const SETTING: &str = "the kernel setting is not valid";

pub fn cases() -> Vec<FactCases> {
    [Fact::Sysctl, Fact::SysctlPersisted].map(of).into()
}

fn of(fact: Fact) -> FactCases {
    let mut cases = FactCases::new(
        fact,
        Counts {
            refused: 24,
            accepted: 5,
            refused_in_batch: 22,
            unknown_ids: 0,
        },
    );
    let takes = format!("{} takes one kernel setting", fact.name());
    cases.refuse(&[], &takes);
    cases.refuse(&["net.ipv4.ip_forward", "extra"], &takes);
    for key in [
        "net",
        "net.",
        ".net.a",
        "net..a",
        "Net.a",
        "a-b.c",
        "net/ipv4/ip_forward",
        "net.*.a",
        "a.b.c.d.e.f.g.h",
        // The two settings that hold a secret.
        "net.ipv4.tcp_fastopen_key",
        "net.ipv6.conf.all.stable_secret",
    ] {
        cases.refuse(&[key], SETTING);
    }
    cases.refuse_metas(&["net.ipv4.ip_forward"], 0, SETTING);
    for key in [
        "a.b",
        "a.b.c.d.e.f.g",
        "net.ipv4.conf.br-1.rp_filter",
        "net.ipv4.tcp_fastopen",
        "net.stable_secret.a",
    ] {
        cases.accept(&[key]);
    }
    cases
}
