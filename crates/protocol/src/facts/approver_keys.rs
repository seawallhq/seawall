//! The enrolled approver keys: `approver_keys`.

use super::{Arguments, Compares, FactRecord, MAX_OUTPUT, ValueForm};
use crate::parse::approvers::{MAX_APPROVERS, REASONS};
use crate::sshsig::{valid_fingerprint, valid_key_id};

/// The name of the fact `approver_keys`: the keys of the target's approvers file.
pub const NAME: &str = "approver_keys";

/// `approver_keys`: `none`, `invalid <reason>` with a reason of the approvers file, or 1 to 64 lines
/// `<key id> <SHA256 fingerprint>` with no key id and no fingerprint twice.
pub(super) const APPROVER_KEYS: FactRecord = FactRecord {
    name: NAME,
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm::lines(valid_approver_keys, &[], &[Compares::NotEmpty]),
    max_output: MAX_OUTPUT,
};

fn valid_approver_keys(value: &str) -> bool {
    if value == "none" {
        return true;
    }
    // A reason never carries a `SHA256:` fingerprint and a key line always does, so a value
    // that starts with the key id `invalid` falls through to the key lines.
    if value
        .strip_prefix("invalid ")
        .is_some_and(|reason| REASONS.contains(&reason))
    {
        return true;
    }
    let mut ids = Vec::new();
    let mut fingerprints = Vec::new();
    for line in value.split('\n') {
        let Some((id, fingerprint)) = line.split_once(' ') else {
            return false;
        };
        if !valid_key_id(id)
            || !valid_fingerprint(fingerprint)
            || ids.contains(&id)
            || fingerprints.contains(&fingerprint)
        {
            return false;
        }
        ids.push(id);
        fingerprints.push(fingerprint);
    }
    ids.len() <= MAX_APPROVERS
}

#[cfg(test)]
mod tests {
    use super::NAME;
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::ApproverKeys,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: true,
                fields: 0,
                arguments: 0,
                unknown_id: None,
            },
        );
    }

    #[test]
    fn approver_keys_value_form() {
        let fp = |c: char| format!("SHA256:{}", c.to_string().repeat(43));
        // 'E' is 4: its two low bits are zero, as the last character of 32 bytes needs.
        let (a, b) = (fp('A'), fp('E'));
        let two = format!("alice {a}\nbob-2 {b}");
        let many = |n: usize| {
            (0..n)
                .map(|i| format!("k{i} SHA256:{:A>43}", format!("{i}A")))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let good = [
            "none".to_string(),
            "invalid bad_line".to_string(),
            "invalid bad_mode".to_string(),
            format!("alice {a}"),
            format!("invalid {a}"),
            format!("alice {a}\ninvalid {b}"),
            two.clone(),
            many(64),
        ];
        for value in &good {
            assert!(Fact::ApproverKeys.can_print(value), "{value:?}");
        }
        let bad = [
            String::new(),
            "None".to_string(),
            "invalid".to_string(),
            "invalid unknown".to_string(),
            "invalid bad_line\n".to_string(),
            format!("alice {a}\n"),
            format!("alice  {a}"),
            format!("Alice {a}"),
            format!("alice SHA256:{}", "A".repeat(42)),
            // The last of 43 characters carries two bits past the 32 bytes, which must be zero.
            format!("alice SHA256:{}B", "A".repeat(42)),
            format!("alice {a}\nalice {b}"),
            format!("alice {a}\nbob {a}"),
            format!("{two}\nnone"),
            many(65),
        ];
        for value in &bad {
            assert!(!Fact::ApproverKeys.can_print(value), "{value:?}");
        }
        assert_eq!(NAME, "approver_keys");
        assert_eq!(Fact::from_name(NAME), Some(Fact::ApproverKeys));
    }
}
