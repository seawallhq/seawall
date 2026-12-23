//! The read of `grub_password`, not built yet.

use super::{Cannot, Host, not_implemented};

pub(super) fn grub_password(_host: &dyn Host) -> Result<String, Cannot> {
    Err(not_implemented())
}
