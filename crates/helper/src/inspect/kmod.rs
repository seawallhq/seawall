//! The read of `kmod`, not built yet.

use super::{Cannot, Host, not_implemented};

pub(super) fn kmod(_host: &dyn Host, _word: &str) -> Result<String, Cannot> {
    Err(not_implemented())
}
