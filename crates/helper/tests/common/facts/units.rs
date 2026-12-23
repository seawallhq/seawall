//! The cases of `active_units` and `unit`.

use protocol::facts::Fact;

use super::super::METAS;
use super::{Counts, FactCases};

const NAME: &str = "the unit name is not valid";

pub fn cases() -> Vec<FactCases> {
    let mut active_units = FactCases::new(
        Fact::ActiveUnits,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    active_units.refuse(&["extra"], "active_units takes no argument");
    active_units.accept(&[]);

    let mut unit = FactCases::new(
        Fact::Unit,
        Counts {
            refused: 25,
            accepted: 7,
            refused_in_batch: 21,
            unknown_ids: 0,
        },
    );
    unit.refuse(&[], "unit takes one unit name");
    unit.refuse(&["ssh.service", "extra"], "unit takes one unit name");
    let long_name = format!("{}.service", "a".repeat(129));
    for name in [
        "",
        ".service",
        "ssh",
        "ssh.",
        "ssh.slice",
        "ssh.Service",
        "a/b.service",
        "a\\x2db.service",
        "a b.service",
        "*.service",
        "ssh.service.d",
        "getty@.service",
        &long_name,
    ] {
        unit.refuse(&[name], NAME);
    }
    // A leading - is left out: `-.mount` is a unit, so `-ssh.service` has the form.
    for meta in METAS.into_iter().flatten() {
        unit.refuse(&[&format!("ssh.service{meta}")], NAME);
    }
    let longest = format!("{}.timer", "a".repeat(128));
    for name in [
        "ssh.service",
        "-.mount",
        "getty@tty1.service",
        "ctrl-alt-del.target",
        "a:b_c.path",
        "x.socket",
        &longest,
    ] {
        unit.accept(&[name]);
    }
    vec![active_units, unit]
}
