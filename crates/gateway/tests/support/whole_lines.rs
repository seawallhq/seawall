//! A read of a record that a gateway can be writing.

use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

/// Reads the record. While its last line has no line feed yet, it reads again, until the limit. Any
/// other error of the read is the result at once.
pub fn whole_lines(
    limit: Duration,
    mut read: impl FnMut() -> Result<Vec<Value>, evidence::Error>,
) -> Result<Vec<Value>, evidence::Error> {
    let start = Instant::now();
    loop {
        match read() {
            Err(evidence::Error::Malformed { reason, .. })
                if reason == "no line feed at the end" && start.elapsed() < limit =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }
}
