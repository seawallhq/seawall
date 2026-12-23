//! The read of `approver_keys`: the approvers file, with the file checks of a signed `apply`
//! ([`crate::signature`]).

use protocol::parse::approvers;

use super::Host;

/// The enrolled keys, `none`, or `invalid <reason>`: every outcome is a value.
pub(super) fn approver_keys(host: &dyn Host) -> String {
    match host
        .approvers_file()
        .and_then(|bytes| approvers::parse(&bytes))
    {
        Ok(file) => approvers::approver_keys_value(&file),
        Err(e) => format!("invalid {}", e.reason()),
    }
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;
    use protocol::parse::approvers::ApproversError;

    use crate::inspect::testing::*;
    use crate::signature::testing;

    fn approvers(text: Result<&str, ApproversError>) -> Fake {
        let mut fake = Fake::new();
        fake.approvers = text.map(|t| t.as_bytes().to_vec());
        fake
    }

    #[test]
    fn approver_keys_prints_the_enrolled_keys() {
        let alice = fixture("sshsig", "approver.pub");
        let bob = fixture("sshsig", "second.pub");
        let fingerprint = |name: &str| {
            fixture("sshsig", &format!("{name}.fingerprint"))
                .split(' ')
                .nth(1)
                .unwrap()
                .to_string()
        };
        let two = format!("# approvers\nalice {alice}bob-2 {bob}");
        assert_eq!(
            approvers(Ok(&two)).read(Fact::ApproverKeys, None).unwrap(),
            format!(
                "alice {}\nbob-2 {}",
                fingerprint("approver"),
                fingerprint("second")
            )
        );
        let fido = testing::hardware_line(3);
        assert_eq!(
            approvers(Ok(&format!("fido {fido}\nhardware-keys-only\n")))
                .read(Fact::ApproverKeys, None)
                .unwrap(),
            format!(
                "hardware-keys-only\nfido {}",
                testing::hardware(3).fingerprint()
            )
        );
        for text in ["", "# no key yet\n", "hardware-keys-only\n"] {
            assert_eq!(
                approvers(Ok(text)).read(Fact::ApproverKeys, None).unwrap(),
                "none",
                "{text:?}"
            );
        }
    }

    #[test]
    fn approver_keys_prints_each_invalid_reason() {
        let alice = fixture("sshsig", "approver.pub");
        let many: String = (0..65u8)
            .map(|i| format!("k{i} {}\n", testing::public_line(i)))
            .collect();
        let cases = [
            (Ok("alice\n".to_string()), "bad_line"),
            (
                Ok(format!("alice {alice}").trim_end().to_string()),
                "bad_line",
            ),
            (Ok(many), "too_many"),
            (Ok(format!("alice {alice}alice {alice}")), "duplicate_id"),
            (Ok(format!("alice {alice}bob {alice}")), "duplicate_key"),
            (Ok(format!("hardware-keys-only\nalice {alice}")), "file_key"),
            (Ok("#".repeat(70 * 1024)), "too_big"),
            (Err(ApproversError::Missing), "missing"),
            (Err(ApproversError::NotRegular), "not_regular"),
            (Err(ApproversError::BadOwner), "bad_owner"),
            (Err(ApproversError::BadMode), "bad_mode"),
        ];
        for (text, reason) in cases {
            let fake = approvers(text.as_deref().map_err(|e| *e));
            assert_eq!(
                fake.read(Fact::ApproverKeys, None).unwrap(),
                format!("invalid {reason}")
            );
        }
    }
}
