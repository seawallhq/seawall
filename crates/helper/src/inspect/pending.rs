//! The read of `pending`: the plan folders and the reverse timers.

use std::collections::BTreeSet;
use std::path::Path;

use protocol::args::valid_plan_id;
use protocol::tables::Program;

use super::{Cannot, Host, run_ok};
use crate::fsops::FsError;
use crate::signature::SIGNED_DIR;

/// The folder of the saved states, whose plan folders `pending` lists.
pub const STATE_DIR: &str = "/var/lib/seawall-target";

pub(super) fn pending(host: &dyn Host) -> Result<String, Cannot> {
    let mut ids = BTreeSet::new();
    match host.plan_dirs(Path::new(STATE_DIR)) {
        // The folder of the nonce files has the form of a plan id, and is none.
        Ok(names) => ids.extend(
            names
                .into_iter()
                .filter(|n| valid_plan_id(n) && n != SIGNED_DIR),
        ),
        Err(FsError::NotDirectory) => {
            return Err(Cannot(format!("{STATE_DIR} is not a directory")));
        }
        Err(_) => return Err(Cannot(format!("{STATE_DIR} cannot be read"))),
    }
    let units = run_ok(
        host,
        Program::Systemctl,
        &[
            "list-units",
            "--all",
            "--plain",
            "--no-legend",
            "--no-pager",
            "--type=timer",
            "seawall-reverse-*.timer",
        ],
        "systemctl list-units failed",
    )?;
    for line in units.split('\n') {
        // A failed unit can carry a mark in the first column, so the unit is the first of fields
        // 1 and 2 that ends in .timer.
        let unit = line
            .split([' ', '\t'])
            .filter(|f| !f.is_empty())
            .take(2)
            .find(|f| f.ends_with(".timer"));
        let id = unit
            .and_then(|u| u.strip_prefix("seawall-reverse-"))
            .and_then(|u| u.strip_suffix(".timer"));
        if let Some(id) = id.filter(|id| valid_plan_id(id)) {
            ids.insert(id.to_string());
        }
    }
    if ids.is_empty() {
        return Ok("none".to_string());
    }
    Ok(ids.into_iter().collect::<Vec<_>>().join("\n"))
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use super::STATE_DIR;
    use crate::inspect::testing::*;

    #[test]
    fn pending_merges_and_sorts() {
        let mut fake = Fake::new().program(
            LIST_UNITS,
            0,
            "seawall-reverse-p1.timer loaded active waiting Reverse\n\
             \u{25cf} seawall-reverse-a1.timer loaded failed failed Reverse\n\
             seawall-reverse-bad.id.timer loaded active waiting x\n\
             seawall-reverse-.timer loaded active waiting x\n\
             other.timer loaded active waiting x\n\
             x y seawall-reverse-third.timer\n\
             seawall-reverse-Z9.timer\n",
        );
        // The folder of the nonce files is no plan.
        fake.plans = Some(vec![
            "p1".into(),
            "b2".into(),
            "0bad".into(),
            "_c".into(),
            "signed".into(),
        ]);
        assert_eq!(
            fake.read(Fact::Pending, None).unwrap(),
            "Z9\n_c\na1\nb2\np1"
        );
        let none = Fake::new().program(LIST_UNITS, 0, "");
        assert_eq!(none.read(Fact::Pending, None).unwrap(), "none");
    }

    #[test]
    fn pending_reasons() {
        let mut not_dir = Fake::new().program(LIST_UNITS, 0, "");
        not_dir.plans = None;
        assert_eq!(
            not_dir.read(Fact::Pending, None).unwrap_err(),
            "/var/lib/seawall-target is not a directory"
        );
        // Never `none`: a saved state can be there.
        let unread = Fake::new().program(LIST_UNITS, 0, "").denied(STATE_DIR);
        assert_eq!(
            unread.read(Fact::Pending, None).unwrap_err(),
            "/var/lib/seawall-target cannot be read"
        );
        for fake in [
            Fake::new(),
            Fake::new().program(LIST_UNITS, 1, ""),
            Fake::new().signal(LIST_UNITS),
        ] {
            assert_eq!(
                fake.read(Fact::Pending, None).unwrap_err(),
                "systemctl list-units failed"
            );
        }
    }
}
