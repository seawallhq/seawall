//! The read of `apt_setting`, not built yet.

use super::{Cannot, Host, not_implemented};

pub(super) fn apt_setting(_host: &dyn Host, _word: &str) -> Result<String, Cannot> {
    Err(not_implemented())
}
