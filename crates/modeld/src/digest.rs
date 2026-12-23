//! The check of the model file against the digest of the settings.

use std::fs::{File, Metadata};
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use model::config::{LocalRoute, open_regular};
use model::wire::ModelFile;
use sha2::{Digest, Sha256};

/// How old the last change of a file must be before a check. Two writes within one tick of the file
/// system's clock have the same change time, so a result for a newer file can miss the second one.
const SETTLE_TIME: Duration = Duration::from_secs(2);

/// What the service knows about the model file now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileState {
    /// The file has its digest, or the settings name no file.
    Known(ModelFile),
    /// The check runs, or the file changed too recently for one.
    Checking,
    /// The file has another digest, or it cannot be read.
    Mismatch,
}

/// What a check result belongs to. A change of any part needs a new check.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Subject {
    path: PathBuf,
    sha256: String,
    device: u64,
    inode: u64,
    size: u64,
    /// The change time, in seconds and nanoseconds.
    changed: (i64, i64),
}

impl Subject {
    fn new(path: &Path, sha256: &str, meta: &Metadata) -> Self {
        Subject {
            path: path.to_path_buf(),
            sha256: sha256.to_string(),
            device: meta.dev(),
            inode: meta.ino(),
            size: meta.size(),
            changed: (meta.ctime(), meta.ctime_nsec()),
        }
    }

    /// Whether the last change is at least [`SETTLE_TIME`] old. So is one in the future: only a clock
    /// that was set back gives it, and the wait for that time could be long.
    fn settled(&self, now: SystemTime) -> bool {
        let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();
        let nanos = |seconds: i128, rest: i128| seconds * 1_000_000_000 + rest;
        let age = nanos(now.as_secs().into(), now.subsec_nanos().into())
            - nanos(self.changed.0.into(), self.changed.1.into());
        age < 0 || age >= SETTLE_TIME.as_nanos() as i128
    }
}

#[derive(Default)]
struct Checks {
    running: bool,
    /// The last check that ended, and whether the digest matched.
    last: Option<(Subject, bool)>,
}

/// The checks of the model file. At most one runs at a time, and nobody holds the lock during it.
#[derive(Clone, Default)]
pub(crate) struct FileCheck(Arc<Mutex<Checks>>);

/// The check that runs. Dropping it, also in a panic, lets the next one start.
struct Running(FileCheck);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.lock().running = false;
    }
}

impl FileCheck {
    fn lock(&self) -> MutexGuard<'_, Checks> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The state of the model file of the settings. It starts a check in the background when no
    /// result holds for the file as it is now. A file that changed within [`SETTLE_TIME`] gets no
    /// check yet, because its result could not be kept.
    pub fn state(&self, local: &LocalRoute) -> FileState {
        let Some(path) = &local.model_path else {
            return FileState::Known(ModelFile::NotChecked);
        };
        let Ok((file, meta)) = open_regular(path) else {
            return FileState::Mismatch;
        };
        let subject = Subject::new(path, &local.model_sha256, &meta);
        let mut checks = self.lock();
        match &checks.last {
            Some((last, true)) if *last == subject => return FileState::Known(ModelFile::Matched),
            Some((last, false)) if *last == subject => return FileState::Mismatch,
            _ => {}
        }
        if checks.running || !subject.settled(SystemTime::now()) {
            return FileState::Checking;
        }
        checks.running = true;
        // When the thread does not start, its closure is dropped here, and `Running` takes the lock.
        drop(checks);
        let running = Running(self.clone());
        let started = thread::Builder::new().spawn(move || {
            let matched = sha256_hex(file).is_ok_and(|digest| digest == subject.sha256);
            running.0.lock().last = Some((subject, matched));
        });
        if let Err(error) = started {
            crate::log(format_args!(
                "starting the check of `local.model_path`: {error}"
            ));
        }
        FileState::Checking
    }
}

fn sha256_hex(mut file: File) -> io::Result<String> {
    let mut digest = Sha256::new();
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => digest.update(&buffer[..n]),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{Duration, Instant};

    use super::*;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    /// A file that is removed at the end of the test.
    struct TempFile(PathBuf);

    impl TempFile {
        fn new(name: &str, bytes: &[u8]) -> Self {
            let path =
                std::env::temp_dir().join(format!("modeld-digest-{}-{name}", std::process::id()));
            fs::write(&path, bytes).expect("a file");
            TempFile(path)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn route(path: &Path, sha256: &str) -> LocalRoute {
        LocalRoute {
            url: "http://127.0.0.1:1/v1".to_string(),
            model: "m".to_string(),
            model_sha256: sha256.to_string(),
            model_path: Some(path.to_path_buf()),
            api_key_file: None,
            timeout_seconds: 1,
            max_output_tokens: 1,
        }
    }

    /// Waits until the last change of a file is old enough for a check.
    fn wait_old() {
        thread::sleep(SETTLE_TIME + Duration::from_millis(100));
    }

    fn settled(check: &FileCheck, route: &LocalRoute) -> FileState {
        let start = Instant::now();
        loop {
            match check.state(route) {
                FileState::Checking => {
                    assert!(start.elapsed() < Duration::from_secs(20), "no result");
                    thread::sleep(Duration::from_millis(2));
                }
                state => return state,
            }
        }
    }

    #[test]
    fn every_part_of_the_subject_counts() {
        let file = TempFile::new("subject", b"abc");
        let meta = fs::metadata(&file.0).expect("metadata");
        let subject = Subject::new(&file.0, ABC, &meta);
        assert_eq!(subject, Subject::new(&file.0, ABC, &meta));
        let change = |edit: fn(&mut Subject)| {
            let mut other = subject.clone();
            edit(&mut other);
            assert_ne!(subject, other);
        };
        change(|other| other.path.push("x"));
        change(|other| other.sha256.clear());
        change(|other| other.device += 1);
        change(|other| other.inode += 1);
        change(|other| other.size += 1);
        change(|other| other.changed.0 += 1);
        change(|other| other.changed.1 += 1);
    }

    #[test]
    fn a_recent_change_is_not_settled() {
        let file = TempFile::new("settled", b"abc");
        let mut subject = Subject::new(&file.0, ABC, &fs::metadata(&file.0).expect("metadata"));
        subject.changed = (1000, 999_999_999);
        for (seconds, nanos, settled) in [
            (1000, 999_999_999, false),
            (1002, 999_999_998, false),
            (1002, 999_999_999, true),
            (5000, 0, true),
            // The clock was set back.
            (1000, 999_999_998, true),
            (0, 0, true),
        ] {
            let now = UNIX_EPOCH + Duration::new(seconds, nanos);
            assert_eq!(subject.settled(now), settled, "{seconds}.{nanos:09}");
        }
    }

    #[test]
    fn a_file_that_just_changed_gets_no_result() {
        let file = TempFile::new("recent", b"abc");
        let good = route(&file.0, ABC);
        // A slow machine can take longer than the limit between the two lines, so it tries again.
        let start = Instant::now();
        let check = loop {
            assert!(start.elapsed() < Duration::from_secs(20), "too slow");
            let check = FileCheck::default();
            let change = Instant::now();
            fs::write(&file.0, b"abc").expect("a new change time");
            assert_eq!(check.state(&good), FileState::Checking);
            if change.elapsed() < SETTLE_TIME {
                break check;
            }
        };
        let checks = check.lock();
        assert!(!checks.running && checks.last.is_none());
        drop(checks);
        // A write of the same size, right after the first look at the file.
        fs::write(&file.0, b"abd").expect("other bytes");
        assert_eq!(settled(&check, &good), FileState::Mismatch);
    }

    #[test]
    fn a_result_holds_until_the_file_or_its_digest_changes() {
        let file = TempFile::new("holds", b"abc");
        wait_old();
        let check = FileCheck::default();
        let good = route(&file.0, ABC);
        assert_eq!(check.state(&good), FileState::Checking);
        let matched = FileState::Known(ModelFile::Matched);
        assert_eq!(settled(&check, &good), matched);
        assert_eq!(check.state(&good), matched);

        let other = route(&file.0, &"0".repeat(64));
        assert_eq!(check.state(&other), FileState::Checking);
        assert_eq!(settled(&check, &other), FileState::Mismatch);
        assert_eq!(check.state(&other), FileState::Mismatch);

        assert_eq!(settled(&check, &good), matched);
        fs::write(&file.0, b"abcd").expect("a longer file");
        assert_eq!(check.state(&good), FileState::Checking);
        assert_eq!(settled(&check, &good), FileState::Mismatch);
    }

    #[test]
    fn one_check_runs_at_a_time_and_a_lost_one_starts_again() {
        let file = TempFile::new("lost", b"abc");
        wait_old();
        let check = FileCheck::default();
        check.lock().running = true;
        let running = Running(check.clone());
        let good = route(&file.0, ABC);
        assert_eq!(check.state(&good), FileState::Checking);
        assert!(check.lock().last.is_none());
        // The end of a thread without a result, such as after a panic.
        drop(running);
        assert_eq!(settled(&check, &good), FileState::Known(ModelFile::Matched));
    }
}
