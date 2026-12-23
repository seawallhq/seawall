//! The read of `kernel_release`, not built yet.

use super::{Cannot, Host, not_implemented};

pub(super) fn kernel_release(_host: &dyn Host) -> Result<String, Cannot> {
    Err(not_implemented())
}
