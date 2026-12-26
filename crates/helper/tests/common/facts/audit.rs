//! The cases of `audit_ruleset`, `audit_ruleset_persisted` and `audit_status`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

const RULESET: &str = "the audit ruleset is not valid";

pub fn cases() -> Vec<FactCases> {
    let mut status = FactCases::new(
        Fact::AuditStatus,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    status.refuse(&["x"], "audit_status takes no argument");
    status.accept(&[]);
    vec![
        ruleset(Fact::AuditRuleset),
        ruleset(Fact::AuditRulesetPersisted),
        status,
    ]
}

fn ruleset(fact: Fact) -> FactCases {
    let mut cases = FactCases::new(
        fact,
        Counts {
            refused: 20,
            accepted: 17,
            refused_in_batch: 14,
            unknown_ids: 4,
        },
    );
    let takes = format!("{} takes one audit ruleset", fact.name());
    cases.refuse(&[], &takes);
    cases.refuse(&["access", "cron"], &takes);
    // The argument `privileged` of the catalogue is no entry of the table.
    let longest = "a".repeat(64);
    for ruleset in ["privileged", "later-2", &longest, "time"] {
        cases.refuse(&[ruleset], RULESET);
    }
    let too_long = "a".repeat(65);
    for ruleset in ["time_change", "/etc/audit", &too_long] {
        cases.refuse(&[ruleset], RULESET);
    }
    cases.refuse_metas(&["access"], 0, RULESET);
    for ruleset in protocol::tables::AUDIT_RULESETS {
        cases.accept(&[ruleset]);
    }
    cases
}
