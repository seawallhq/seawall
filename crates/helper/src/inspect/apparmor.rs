//! The read of `apparmor`, not built yet.

use super::{Cannot, Host, not_implemented};

pub(super) fn apparmor(_host: &dyn Host) -> Result<String, Cannot> {
    Err(not_implemented())
}
