//! The reads of `mount` and `mount_persisted`, not built yet.

use super::{Cannot, Host, not_implemented};

pub(super) fn mount(_host: &dyn Host, _word: &str) -> Result<String, Cannot> {
    Err(not_implemented())
}

pub(super) fn mount_persisted(_host: &dyn Host, _word: &str) -> Result<String, Cannot> {
    Err(not_implemented())
}
