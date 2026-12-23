//! The read of `nonce`: the nonce file of a signed plan and the lock of the write modes. It changes
//! neither.

use std::path::Path;

use super::{Cannot, Host, STATE_DIR};
use crate::signature::SIGNED_DIR;

/// The name of the lock file of the write modes in [`STATE_DIR`].
pub const LOCK_FILE: &str = ".lock";

/// Whether the nonce of a signed plan is used. Any entry with its name counts, also a file that a
/// power loss cut, because the claim refuses the block for each. The lock is read after the nonce:
/// a run that changes the target claims the nonce under the lock and holds the lock to its end, also
/// while it waits for the lock of the table files. So a used nonce and then a free lock say that the
/// run which claimed it has ended. In the other order, a run could take the lock and claim between
/// the two reads.
pub(super) fn nonce(host: &dyn Host, nonce: &str) -> Result<String, Cannot> {
    let state = Path::new(STATE_DIR);
    let used = host
        .has_entry(&state.join(SIGNED_DIR).join(nonce))
        .map_err(|_| Cannot::new("the folder of the used nonces cannot be read"))?;
    if !used {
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

    /// The nonce file is read before the lock, and an unused nonce needs no look at the lock.
    #[test]
    fn nonce_reads_the_file_and_then_the_lock() {
        const NONCE: &str = "0123456789abcdef0123456789abcdef";
        let file = Path::new("/var/lib/seawall-target/signed").join(NONCE);
        let lock = PathBuf::from("/var/lib/seawall-target/.lock");
        let no_folder = "the folder of the used nonces cannot be read";
        let no_lock = "the lock of the write modes cannot be read";
        for (nonce, lock_free, want, reads_lock) in [
            (Some(false), Some(false), Ok("unused"), false),
            (Some(true), Some(false), Ok("held"), true),
            (Some(true), Some(true), Ok("used"), true),
            (None, Some(true), Err(no_folder), false),
            (Some(true), None, Err(no_lock), true),
        ] {
            let mut fake = Fake::new();
            fake.nonce = nonce;
            fake.lock_free = lock_free;
            let got = fake.read(Fact::Nonce, Some(NONCE));
            let got = got.as_deref().map_err(String::as_str);
            assert_eq!(got, want);
            let mut paths = vec![file.clone()];
            if reads_lock {
                paths.push(lock.clone());
            }
            assert_eq!(*fake.read.borrow(), paths, "{want:?}");
            assert!(fake.ran.borrow().is_empty());
        }
    }
}
