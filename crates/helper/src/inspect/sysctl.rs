//! The reads of `sysctl` and `sysctl_persisted`, not built yet.

use super::{Cannot, Host, not_implemented};

pub(super) fn sysctl(_host: &dyn Host, _word: &str) -> Result<String, Cannot> {
    Err(not_implemented())
}

pub(super) fn sysctl_persisted(_host: &dyn Host, _word: &str) -> Result<String, Cannot> {
    Err(not_implemented())
}
