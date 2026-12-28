//! What the test files of this crate share.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// How long a test waits for something that must happen. It is long, because a busy machine makes the
/// start of a program slow. It must be shorter than what would end the wait without the behavior under
/// test, so a test that waits for a stalled request to end gives the service limits above it.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// A folder that is removed at the end of the test. Its path is short, because the path of a Unix
/// socket has a limit of about 100 bytes.
pub struct Folder(pub PathBuf);

impl Folder {
    pub fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("lk-{}-{n}", std::process::id()));
        fs::create_dir(&path).expect("a new folder");
        Folder(path)
    }

    pub fn socket(&self) -> PathBuf {
        self.0.join("s")
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
