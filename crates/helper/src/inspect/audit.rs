//! The reads of `audit_ruleset`, `audit_ruleset_persisted` and `audit_status`, not built yet.

use super::{Cannot, Host, not_implemented};

pub(super) fn audit_ruleset(_host: &dyn Host, _word: &str) -> Result<String, Cannot> {
    Err(not_implemented())
}

pub(super) fn audit_ruleset_persisted(_host: &dyn Host, _word: &str) -> Result<String, Cannot> {
    Err(not_implemented())
}

pub(super) fn audit_status(_host: &dyn Host) -> Result<String, Cannot> {
    Err(not_implemented())
}
