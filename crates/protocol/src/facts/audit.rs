//! The audit system: `audit_status`, `audit_ruleset` and `audit_ruleset_persisted`.

use super::forms::{COUNT, split_fields, valid_count};
use super::{ArgForm, Arguments, FactRecord, FieldForm, ItemKey, MAX_OUTPUT, ValueForm};
use crate::args::valid_audit_ruleset;
use crate::tables::AUDIT_RULESETS;

/// `audit_ruleset <ruleset>`: `complete`, or `missing <n>` with the number of rules of the ruleset
/// that the kernel does not have.
pub(super) const AUDIT_RULESET: FactRecord = FactRecord {
    name: "audit_ruleset",
    implemented: true,
    arguments: RULESET,
    value: COVERAGE,
    max_output: MAX_OUTPUT,
};

/// `audit_ruleset_persisted <ruleset>`: the same for the rules that a boot loads.
pub(super) const AUDIT_RULESET_PERSISTED: FactRecord = FactRecord {
    name: "audit_ruleset_persisted",
    implemented: true,
    arguments: RULESET,
    value: COVERAGE,
    max_output: MAX_OUTPUT,
};

/// `audit_status`: `not-installed`, or `<enabled flag> <failure flag> <backlog limit>`. Field 1 is a
/// flag, so the read keys an item.
pub(super) const AUDIT_STATUS: FactRecord = FactRecord {
    name: "audit_status",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm {
        fields: STATUS_FIELDS,
        item_key: ItemKey::Read,
        ..ValueForm::one_line(|value| {
            value == "not-installed" || split_fields(STATUS_FIELDS, value).is_some()
        })
    },
    max_output: MAX_OUTPUT,
};

const RULESET: Arguments = Arguments {
    forms: &[ArgForm::id(
        |word| AUDIT_RULESETS.contains(&word),
        valid_audit_ruleset,
    )],
    takes: "one audit ruleset",
    refusal: "the audit ruleset is not valid",
    fit: None,
};

const COVERAGE: ValueForm = ValueForm::one_line(|value| {
    value == "complete"
        || value
            .strip_prefix("missing ")
            .is_some_and(|n| n != "0" && valid_count(n))
});

/// The enabled flag is 2 when the rules are locked until a boot, and the failure flag is 2 when the
/// kernel halts at a failure.
const STATUS_FIELDS: &[FieldForm] = &[
    FieldForm::OneOf(&["0", "1", "2"]),
    FieldForm::OneOf(&["0", "1", "2"]),
    COUNT,
];

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_records() {
        let status = Shape {
            max_output: 65_536,
            unset_words: UNSET,
            multi_line: false,
            fields: 3,
            arguments: 0,
            unknown_id: None,
        };
        shape(Fact::AuditStatus, status);
        for fact in [Fact::AuditRuleset, Fact::AuditRulesetPersisted] {
            let ruleset = Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: false,
                fields: 0,
                arguments: 1,
                unknown_id: Some("the audit ruleset is not valid"),
            };
            shape(fact, ruleset);
            takes(
                fact,
                &["time-change", "access"],
                &["", "Access", "time_change", "privileged", "access "],
            );
        }
    }

    #[test]
    fn the_values() {
        prints(
            Fact::AuditStatus,
            &["not-installed", "0 0 0", "1 1 8192", "2 2 4294967295"],
            &[
                "",
                "none",
                "1 1",
                "3 1 64",
                "1 3 64",
                "1 1 064",
                "1 1 4294967296",
                "1 1 64 0",
                "1  1 64",
                "1 1 64\n",
                "not-installed 1 64",
            ],
        );
        for fact in [Fact::AuditRuleset, Fact::AuditRulesetPersisted] {
            prints(
                fact,
                &["complete", "missing 1", "missing 18"],
                &[
                    "",
                    "missing",
                    "missing 0",
                    "missing 01",
                    "missing -1",
                    "missing 1 2",
                    "complete\n",
                    "Complete",
                ],
            );
        }
    }

    #[test]
    fn the_fields() {
        has_fields(
            Fact::AuditStatus,
            &[
                (1, "2", true),
                (1, "not-installed", false),
                (2, "3", false),
                (3, "8192", true),
                (4, "0", false),
            ],
        );
    }

    /// A ruleset of a later version is a refusal of its own entry in a batch.
    #[test]
    fn an_unknown_ruleset_has_the_form_of_a_ruleset() {
        for fact in [Fact::AuditRuleset, Fact::AuditRulesetPersisted] {
            for word in ["later", "later-2", "privileged", &"a".repeat(64)] {
                assert!(fact.is_unknown_id(&[word]), "{fact:?} {word:?}");
            }
            for word in ["", "time-change", "2x", "-x", "a_b", "a/b", &"a".repeat(65)] {
                assert!(!fact.is_unknown_id(&[word]), "{fact:?} {word:?}");
            }
        }
    }
}
