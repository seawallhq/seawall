//! The read of `pending`: the names of the waiting plans and the reverse timers.

use std::collections::BTreeSet;
use std::io;
use std::path::Path;

use protocol::args::valid_plan_id;
use protocol::tables::Program;

use super::{Cannot, Host, run_ok};
use crate::fsops::FsError;
use crate::kind::Kind;
use crate::signature::SIGNED_DIR;

/// The folder of the lock of the write modes and of a folder for each kind of fix, which holds the
/// saved states and the used nonces of the kind.
pub const STATE_DIR: &str = "/var/lib/seawall-target";

/// The folder of the names of the waiting plans: a folder for each kind of fix, with an empty file for
/// each saved state. It is outside [`STATE_DIR`], so that `pending` needs no look at that folder.
pub const PENDING_DIR: &str = "/var/lib/seawall-pending";

/// The start of the name of an undo timer: that of the account fix, of the SSH fix and of the firewall
/// fix, as `protocol::recipe::UndoTimer` writes them.
const TIMERS: [&str; 3] = [
    "seawall-reverse-",
    "seawall-undo-ssh@",
    "seawall-undo-firewall@",
];

/// The names in the folder of one kind. A folder that does not exist has none, unless the folder of the
/// saved states of the kind is there. Any other failed read is an error, because the caller takes a
/// plan that is not listed as one with no saved state.
///
/// The helper makes the folder of the names first. So the saved states with no names say that somebody
/// removed the names, or that their file system is not mounted. Only the existence of the folder of the
/// saved states is asked, never what is in it. The names are read again after it, because a first
/// `apply` can make both folders between the two looks.
fn names(host: &dyn Host, kind: Kind) -> Result<Vec<String>, Cannot> {
    let dir = Path::new(PENDING_DIR).join(kind.folder());
    let is_missing =
        |e: &FsError| matches!(e, FsError::Io(e) if e.kind() == io::ErrorKind::NotFound);
    let mut names = host.list_names(&dir);
    if names.as_ref().is_err_and(is_missing) {
        let state = Path::new(STATE_DIR).join(kind.folder());
        match host.has_entry(&state) {
            Ok(false) => return Ok(Vec::new()),
            Ok(true) => names = host.list_names(&dir),
            Err(_) => return Err(Cannot(format!("{} cannot be read", state.display()))),
        }
    }
    names.map_err(|e| match e {
        e if is_missing(&e) => Cannot(format!(
            "{} is missing, but {STATE_DIR}/{} is there",
            dir.display(),
            kind.folder()
        )),
        FsError::Io(e) if e.kind() == io::ErrorKind::NotADirectory => {
            Cannot(format!("{} is not a directory", dir.display()))
        }
        _ => Cannot(format!("{} cannot be read", dir.display())),
    })
}

pub(super) fn pending(host: &dyn Host) -> Result<String, Cannot> {
    let mut ids = BTreeSet::new();
    for kind in Kind::ALL {
        // No plan has the name of the folder of the nonce files.
        ids.extend(
            names(host, kind)?
                .into_iter()
                .filter(|n| valid_plan_id(n) && n != SIGNED_DIR),
        );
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
            "seawall-undo-ssh@*.timer",
            "seawall-undo-firewall@*.timer",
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
            .and_then(|u| TIMERS.iter().find_map(|start| u.strip_prefix(start)))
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
    use std::io;
    use std::path::PathBuf;

    use protocol::facts::Fact;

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
             seawall-reverse-Z9.timer\n\
             seawall-undo-ssh@s_2.timer loaded active waiting x\n\
             seawall-undo-firewall@f-1.timer loaded active waiting x\n",
        );
        fake = fake
            .names("ssh", &["p1", "0bad", ".p3.new"])
            .names("account", &["b2", "signed"])
            .names("firewall", &["_c", "p1"]);
        assert_eq!(
            fake.read(Fact::Pending, None).unwrap(),
            "Z9\n_c\na1\nb2\nf-1\np1\ns_2"
        );
        let none = Fake::new().program(LIST_UNITS, 0, "");
        assert_eq!(none.read(Fact::Pending, None).unwrap(), "none");
    }

    /// The names of each kind alone, with the other folders missing.
    #[test]
    fn pending_reads_the_folder_of_each_kind() {
        for kind in ["ssh", "account", "firewall"] {
            let fake = Fake::new().program(LIST_UNITS, 0, "").names(kind, &["p1"]);
            assert_eq!(fake.read(Fact::Pending, None).unwrap(), "p1", "{kind}");
        }
    }

    /// The folder of the names of a kind is missing. With no state folder of the kind there is no plan.
    /// Else the names are lost, and never `none`: only the existence of the state folder is read.
    #[test]
    fn a_missing_folder_of_the_names() {
        for kind in ["ssh", "account", "firewall"] {
            let state = PathBuf::from("/var/lib/seawall-target").join(kind);
            for (there, reason) in [
                (
                    Some(true),
                    format!(
                        "/var/lib/seawall-pending/{kind} is missing, but {} is there",
                        state.display()
                    ),
                ),
                (None, format!("{} cannot be read", state.display())),
            ] {
                let mut fake = Fake::new().program(LIST_UNITS, 0, "");
                fake.nonces.insert(state.clone(), there);
                assert_eq!(fake.read(Fact::Pending, None).unwrap_err(), reason);
                assert!(
                    fake.read
                        .borrow()
                        .iter()
                        .all(|p| p.parent() == state.parent())
                );
                // With the names there, the state folder is not asked.
                let mut fake = Fake::new().program(LIST_UNITS, 0, "").names(kind, &["p1"]);
                fake.nonces.insert(state.clone(), there);
                assert_eq!(fake.read(Fact::Pending, None).unwrap(), "p1");
            }
        }
    }

    #[test]
    fn pending_reasons() {
        // Never `none`: a saved state can be there.
        type Error = fn() -> io::Error;
        let errors: [(Error, &str); 3] = [
            (|| io::ErrorKind::NotADirectory.into(), "is not a directory"),
            (|| io::ErrorKind::PermissionDenied.into(), "cannot be read"),
            // A link on the path.
            (
                || io::Error::from_raw_os_error(rustix::io::Errno::LOOP.raw_os_error()),
                "cannot be read",
            ),
        ];
        for kind in ["ssh", "account", "firewall"] {
            for (error, reason) in errors {
                let mut fake = Fake::new()
                    .program(LIST_UNITS, 0, "")
                    .names("ssh", &["p1"])
                    .names("firewall", &["p2"]);
                fake.pending.insert(kind.to_string(), Err(error));
                assert_eq!(
                    fake.read(Fact::Pending, None).unwrap_err(),
                    format!("/var/lib/seawall-pending/{kind} {reason}")
                );
            }
        }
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
