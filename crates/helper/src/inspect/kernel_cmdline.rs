//! The read of `kernel_cmdline`, not built yet.

use super::{Cannot, Host, not_implemented};

pub(super) fn kernel_cmdline(_host: &dyn Host, _word: &str) -> Result<String, Cannot> {
    Err(not_implemented())
}
