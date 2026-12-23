//! The read of `banner`, not built yet.

use super::{Cannot, Host, not_implemented};

pub(super) fn banner(_host: &dyn Host, _word: &str) -> Result<String, Cannot> {
    Err(not_implemented())
}
