//! The cases of `audit_ruleset`, `audit_ruleset_persisted` and `audit_status`, declared only.

use protocol::facts::Fact;

use super::FactCases;

pub fn cases() -> Vec<FactCases> {
    vec![
        FactCases::declared(Fact::AuditRuleset, "time-change"),
        FactCases::declared(Fact::AuditRulesetPersisted, "time-change"),
        FactCases::declared(Fact::AuditStatus, "x"),
    ]
}
