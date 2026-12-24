//! The read of `nonce`: the nonce file of a signed plan and the lock of the write modes. It changes
//! neither.

use std::path::Path;

use super::{Cannot, Host, STATE_DIR};
use crate::kind::Kind;
use crate::signature::SIGNED_DIR;

/// The name of the lock file of the write modes in [`STATE_DIR`].
pub const LOCK_FILE: &str = ".lock";

/// Whether the nonce of a signed plan is used. The fact does not get the kind of the plan, so it looks
/// in the folder of each kind, and an entry in one of them is enough. Any entry with its name counts,
/// also a file that a power loss cut, because the claim refuses the block for each. A folder that
/// cannot be read is an error when no other one has the entry, because the nonce can be in it. The
/// lock is read after the nonce: a run that changes the target claims the nonce under the lock and
/// holds the lock to its end, also while it waits for the lock of the table files. So a used nonce and
/// then a free lock say that the run which claimed it has ended. In the other order, a run could take
/// the lock and claim between the two reads.
pub(super) fn nonce(host: &dyn Host, nonce: &str) -> Result<String, Cannot> {
    let state = Path::new(STATE_DIR);
    let entries = Kind::ALL
        .map(|kind| host.has_entry(&state.join(kind.folder()).join(SIGNED_DIR).join(nonce)));
    if !entries.iter().any(|entry| matches!(entry, Ok(true))) {
        if entries.iter().any(Result::is_err) {
            return Err(Cannot::new("the folder of the used nonces cannot be read"));
        }
        return Ok("unused".to_string());
    }
    let free = host
        .lock_is_free(&state.join(LOCK_FILE))
        .map_err(|_| Cannot::new("the lock of the write modes cannot be read"))?;
    Ok(if free { "used" } else { "held" }.to_string())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use protocol::facts::Fact;

    use crate::inspect::testing::*;

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    fn files() -> [PathBuf; 3] {
        ["ssh", "account", "firewall"].map(|kind| {
            Path::new("/var/lib/seawall-target")
                .join(kind)
                .join("signed")
                .join(NONCE)
        })
    }

    /// The nonce files are read before the lock, and an unused nonce needs no look at the lock.
    #[test]
    fn nonce_reads_the_files_and_then_the_lock() {
        let lock = PathBuf::from("/var/lib/seawall-target/.lock");
        let no_folder = Err("the folder of the used nonces cannot be read");
        let no_lock = Err("the lock of the write modes cannot be read");
        let (no, yes, bad) = (Some(false), Some(true), None);
        let mut cases = vec![([no; 3], Some(false), Ok("unused"), false)];
        for at in 0..3 {
            let one = |other, this| {
                let mut entries = [other; 3];
                entries[at] = this;
                entries
            };
            cases.extend([
                (one(no, yes), Some(false), Ok("held"), true),
                (one(no, yes), Some(true), Ok("used"), true),
                (one(no, yes), None, no_lock, true),
                // The folder of another kind that cannot be read does not hide the entry.
                (one(bad, yes), Some(true), Ok("used"), true),
                // Never `unused`: the nonce can be in the folder that cannot be read.
                (one(no, bad), Some(true), no_folder, false),
            ]);
        }
        for (entries, lock_free, want, reads_lock) in cases {
            let mut fake = Fake::new();
            fake.nonces = files().into_iter().zip(entries).collect();
            fake.lock_free = lock_free;
            let got = fake.read(Fact::Nonce, Some(NONCE));
            let got = got.as_deref().map_err(String::as_str);
            assert_eq!(got, want, "{entries:?}");
            let mut paths = files().to_vec();
            if reads_lock {
                paths.push(lock.clone());
            }
            assert_eq!(*fake.read.borrow(), paths, "{entries:?}");
            assert!(fake.ran.borrow().is_empty());
        }
    }
}
