//! The read of `time_sync`, not built yet.

use super::{Cannot, Host, not_implemented};

pub(super) fn time_sync(_host: &dyn Host) -> Result<String, Cannot> {
    Err(not_implemented())
}
