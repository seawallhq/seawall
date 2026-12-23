//! The writer: serialise an event, append it with a flush to disk, and rotate files by size.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::{Error, Event, MIN_VERSION, ZERO_FINGERPRINT, file_name, parse_line, record_files};

/// The fingerprint of a line: the lower-case hexadecimal SHA-256 of the line without its line
/// feed.
pub fn fingerprint(line: &str) -> String {
    hex(&Sha256::digest(line.as_bytes()))
}

/// The bytes in lower-case hexadecimal.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Appends events to the record in one directory.
///
/// Only one writer may write to a directory at a time.
#[derive(Debug)]
pub struct Writer {
    dir: PathBuf,
    max_bytes: u64,
    /// The number of the file that the next line goes into, unless it rotates.
    file_no: u64,
    seq: u64,
    prev: String,
    /// The version of the last line, or [`MIN_VERSION`] for an empty record. An event of a lower
    /// version is refused.
    version: u64,
    /// Set when a rollback failed. The file can then hold a partial line, so the writer refuses
    /// every append until the record is opened again.
    failed: bool,
    /// Makes every write fail, so a test can reach the rollback.
    #[cfg(test)]
    fail_writes: bool,
}

impl Writer {
    /// Opens the record in `dir`, and creates the directory when it is missing.
    ///
    /// A file grows until the next line would take it past `max_bytes`. A line longer than
    /// `max_bytes` still goes into an empty file.
    ///
    /// When the last file does not end with a line feed, its tail belongs to a line that
    /// [`Writer::append`] never acknowledged, so `open` removes it. The writer goes on from the
    /// last line of the highest-numbered file that has lines, and appends into an empty last file.
    /// When the last file is empty, `open` also removes a torn tail from the file before it.
    ///
    /// The last line can be of any version from [`MIN_VERSION`] to [`crate::VERSION`], so the
    /// writer goes on from a record whose last line has an older version: the next line has the
    /// next `seq`, the fingerprint of that line in `prev` and its own event's version in `v`.
    pub fn open(dir: impl AsRef<Path>, max_bytes: u64) -> Result<Writer, Error> {
        let dir = dir.as_ref().to_path_buf();
        create_dirs(&dir)?;
        let files = record_files(&dir)?;
        let mut writer = Writer {
            dir,
            max_bytes,
            file_no: 1,
            seq: 0,
            prev: ZERO_FINGERPRINT.to_string(),
            version: MIN_VERSION,
            failed: false,
            #[cfg(test)]
            fail_writes: false,
        };
        let Some(last) = files.last() else {
            return Ok(writer);
        };
        writer.file_no = files.len() as u64;
        remove_torn_tail(last)?;
        if files.len() > 1 && fs::metadata(last)?.len() == 0 {
            remove_torn_tail(&files[files.len() - 2])?;
        }
        // Only the last file can be empty, so the last line is in one of the last two files.
        for (i, file) in files.iter().enumerate().rev().take(2) {
            let bytes = fs::read(file)?;
            if bytes.is_empty() {
                if i + 1 < files.len() {
                    return Err(Error::Malformed {
                        file: file.clone(),
                        line: 0,
                        reason: "empty file before the last file".into(),
                    });
                }
                continue;
            }
            let body = &bytes[..bytes.len() - 1];
            let start = body.iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1);
            let line_no = body[..start].iter().filter(|&&b| b == b'\n').count() + 1;
            let raw = std::str::from_utf8(&body[start..]).map_err(|e| Error::Malformed {
                file: file.clone(),
                line: line_no,
                reason: e.to_string(),
            })?;
            let (last, seq, _) = parse_line(file, line_no, raw)?;
            writer.seq = seq;
            writer.version = last.version;
            writer.prev = fingerprint(raw);
            break;
        }
        Ok(writer)
    }

    /// Appends one event and returns the fingerprint of its line.
    ///
    /// It returns `Ok` only after the line is written and synced to disk, so an error means
    /// that the caller must not start the action. On an error it removes what it wrote and keeps
    /// its chain state, so the next append retries from the same `seq` and fingerprint.
    ///
    /// Before it writes, it refuses an event whose version is outside [`MIN_VERSION`] to
    /// [`crate::VERSION`], whose kind does not exist in its version or does not allow its state
    /// there ([`Error::StateNotAllowed`]), and an event whose version is lower than the version
    /// of the last line ([`Error::VersionLowered`]).
    pub fn append(&mut self, event: &Event) -> Result<String, Error> {
        if self.failed {
            return Err(Error::Io(io::Error::other(
                "an earlier append could not roll back; open the record again",
            )));
        }
        if !event.kind.allows(event.version, event.state) {
            return Err(Error::StateNotAllowed {
                version: event.version,
                kind: event.kind,
                state: event.state,
            });
        }
        if event.version < self.version {
            return Err(Error::VersionLowered {
                version: event.version,
                previous: self.version,
            });
        }
        let seq = self.seq + 1;
        let body = event.to_line(seq, &self.prev);
        let mut line = body.clone().into_bytes();
        line.push(b'\n');

        let mut file_no = self.file_no;
        let current_len = match fs::metadata(self.dir.join(file_name(file_no))) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e.into()),
        };
        if current_len > 0 && current_len.saturating_add(line.len() as u64) > self.max_bytes {
            file_no += 1;
        }
        let path = self.dir.join(file_name(file_no));
        let mut file = OpenOptions::new().append(true).create(true).open(&path)?;
        let start_len = file.metadata()?.len();
        if let Err(e) = self.write_line(&mut file, &line, start_len == 0) {
            let rollback = if start_len == 0 {
                // The file was empty, so this append may have created it. Remove it, so the
                // writer never appends to a file that has a higher-numbered file after it.
                drop(file);
                fs::remove_file(&path).and_then(|()| sync_dir(&self.dir))
            } else {
                // Remove what this append wrote, so the file ends with the last good line.
                file.set_len(start_len).and_then(|()| file.sync_all())
            };
            if rollback.is_err() {
                self.failed = true;
            }
            return Err(e.into());
        }
        self.file_no = file_no;
        self.seq = seq;
        self.prev = fingerprint(&body);
        self.version = event.version;
        Ok(self.prev.clone())
    }

    /// The `seq` of the last line of the record: the line that the last append wrote, or the
    /// last line that [`Writer::open`] found. 0 for an empty record.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    fn write_line(&self, file: &mut File, line: &[u8], new_file: bool) -> io::Result<()> {
        #[cfg(test)]
        if self.fail_writes {
            return Err(io::Error::other("write failed for the test"));
        }
        file.write_all(line)?;
        file.sync_data()?;
        // The file was empty, so this append may have created it: sync the directory too, so the
        // new directory entry is on disk.
        if new_file {
            sync_dir(&self.dir)?;
        }
        Ok(())
    }
}

/// Truncates a file that does not end with a line feed to its last line feed, or to length 0.
fn remove_torn_tail(path: &Path) -> Result<(), Error> {
    let bytes = fs::read(path)?;
    if bytes.last().is_none_or(|&b| b == b'\n') {
        return Ok(());
    }
    let keep = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1);
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(keep as u64)?;
    file.sync_all()?;
    Ok(())
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// The parent of `path`, or `.` for a relative path of one component.
fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Creates `dir` and its missing parents one level at a time, and syncs the parent of each
/// directory it creates, so every new directory entry is on disk. It always syncs the parent of
/// `dir` too, so a sync that failed in an earlier call is done again.
fn create_dirs(dir: &Path) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = dir;
    while !cur.exists() {
        missing.push(cur);
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => break,
        }
    }
    for d in missing.iter().rev() {
        match fs::create_dir(d) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && d.is_dir() => {}
            Err(e) => return Err(e),
        }
        sync_dir(parent_of(d))?;
    }
    if missing.is_empty() {
        sync_dir(parent_of(dir))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::Write;

    use serde_json::json;

    use super::{Writer, fingerprint};
    use crate::{Event, Kind, State, VERSION, file_name, read_all, verify_chain};

    fn event(target: &str) -> Event {
        Event {
            version: VERSION,
            installation: "inst-1".into(),
            time: "2026-12-17T10:00:00Z".into(),
            corr: None,
            kind: Kind::Check,
            component: None,
            target: Some(target.into()),
            action: None,
            inputs: json!({}),
            outputs: json!({}),
            state: Some(State::Clean),
        }
    }

    #[test]
    fn seq_is_the_seq_of_the_last_line() {
        let tmp =
            std::env::temp_dir().join(format!("evidence-writer-unit-{}-seq", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let dir = tmp.join("record");
        let mut w = Writer::open(&dir, 2000).unwrap();
        assert_eq!(w.seq(), 0);
        w.append(&event("a")).unwrap();
        w.append(&event("b")).unwrap();
        assert_eq!(w.seq(), 2);
        // A failed append keeps the seq of the last line written.
        w.fail_writes = true;
        assert!(w.append(&event("c")).is_err());
        w.fail_writes = false;
        assert_eq!(w.seq(), 2);
        // A writer that opens the record goes on from its last line.
        assert_eq!(Writer::open(&dir, 2000).unwrap().seq(), 2);
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn failed_write_into_a_new_file_removes_it() {
        let tmp = std::env::temp_dir().join(format!(
            "evidence-writer-unit-{}-failed-rotation",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let dir = tmp.join("record");
        let mut w = Writer::open(&dir, 2000).unwrap();
        w.append(&event(&"a".repeat(700))).unwrap();

        // This line does not fit, so the append rotates into file 2, and the write fails.
        w.fail_writes = true;
        assert!(w.append(&event(&"b".repeat(1500))).is_err());
        w.fail_writes = false;
        assert!(!dir.join(file_name(2)).exists());

        // The next small line goes into file 1, which is still the last file.
        let good = w.append(&event("c")).unwrap();
        assert_eq!(verify_chain(&dir).unwrap(), good);
        drop(w);

        // A crash during the next append leaves a torn tail, and open removes it.
        let mut f = OpenOptions::new()
            .append(true)
            .open(dir.join(file_name(1)))
            .unwrap();
        f.write_all(br#"{"v":1,"insta"#).unwrap();
        drop(f);
        let mut w = Writer::open(&dir, 2000).unwrap();
        let fp = w.append(&event("d")).unwrap();
        assert_eq!(read_all(&dir).unwrap().len(), 3);
        assert_eq!(verify_chain(&dir).unwrap(), fp);
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn open_removes_a_torn_tail_before_an_empty_last_file() {
        let tmp = std::env::temp_dir().join(format!(
            "evidence-writer-unit-{}-torn-before-empty",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let dir = tmp.join("record");
        let mut w = Writer::open(&dir, 1 << 20).unwrap();
        let good = w.append(&event("a")).unwrap();
        drop(w);
        let mut f = OpenOptions::new()
            .append(true)
            .open(dir.join(file_name(1)))
            .unwrap();
        f.write_all(br#"{"v":1,"insta"#).unwrap();
        drop(f);
        fs::write(dir.join(file_name(2)), b"").unwrap();

        let mut w = Writer::open(&dir, 1 << 20).unwrap();
        assert_eq!(verify_chain(&dir).unwrap(), good);
        let fp = w.append(&event("b")).unwrap();
        assert_eq!(verify_chain(&dir).unwrap(), fp);
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn fingerprint_is_lower_case_sha256() {
        assert_eq!(
            fingerprint(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            fingerprint("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
