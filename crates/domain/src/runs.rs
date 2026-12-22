//! Run ids.
//!
//! A run id is the `corr` of the run's record lines: `r` and 16 lower-case hex digits, the form
//! that the gateway gives a check run.

/// A new run id, from 8 random bytes.
pub fn new_run_id() -> String {
    format!("r{:016x}", rand::random::<u64>())
}

/// Whether the text has the form of a run id.
pub fn valid_run_id(text: &str) -> bool {
    text.strip_prefix('r').is_some_and(|digits| {
        digits.len() == 16
            && digits
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_ids_are_valid_and_differ() {
        let (one, two) = (new_run_id(), new_run_id());
        assert!(valid_run_id(&one), "{one}");
        assert!(valid_run_id(&two), "{two}");
        assert_ne!(one, two);
    }

    #[test]
    fn other_forms_are_refused() {
        assert!(valid_run_id("r0123456789abcdef"));
        for text in [
            "",
            "r",
            "0123456789abcdef",
            "r0123456789abcde",
            "r0123456789abcdef0",
            "r0123456789ABCDEF",
            "r0123456789abcdeg",
            "R0123456789abcdef",
            "r0123456789abcdef\n",
        ] {
            assert!(!valid_run_id(text), "{text:?}");
        }
    }
}
