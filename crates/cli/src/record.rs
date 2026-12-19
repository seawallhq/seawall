//! The direct reads of the record for `init`, `evidence` and `status`: the verification of the
//! hash chain with its one retry, and the failure of a read.

use std::path::Path;
use std::thread;
use std::time::Duration;

use crate::output::Outcome;

/// The wait before the one retry of a record read that failed.
pub(crate) const RETRY_DELAY: Duration = Duration::from_millis(100);

/// The reason for an error of the record.
pub(crate) fn record_reason(e: &evidence::Error) -> &'static str {
    match e {
        evidence::Error::Io(_) => "record_io",
        evidence::Error::BrokenChain { .. } => "record_broken",
        evidence::Error::Malformed { .. }
        | evidence::Error::StateNotAllowed { .. }
        | evidence::Error::VersionLowered { .. } => "record_malformed",
    }
}

pub(crate) fn record_failure(e: &evidence::Error) -> Outcome {
    Outcome::failure(record_reason(e), e.to_string(), None)
}

/// `verify_chain` on the record, once more after a short wait when it fails. The gateway can be
/// in the middle of an append, so a first read can meet a line that is not finished.
pub(crate) fn verify_twice(record: &Path) -> Result<String, evidence::Error> {
    match evidence::verify_chain(record) {
        Ok(fp) => Ok(fp),
        Err(_) => {
            thread::sleep(RETRY_DELAY);
            evidence::verify_chain(record)
        }
    }
}
