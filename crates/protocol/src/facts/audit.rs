//! The facts `audit_ruleset`, `audit_ruleset_persisted` and `audit_status`, declared only.

use super::FactRecord;

pub(super) const AUDIT_RULESET: FactRecord = FactRecord::declared("audit_ruleset");
pub(super) const AUDIT_RULESET_PERSISTED: FactRecord =
    FactRecord::declared("audit_ruleset_persisted");
pub(super) const AUDIT_STATUS: FactRecord = FactRecord::declared("audit_status");
