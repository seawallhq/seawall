//! The writer: serialise an event, append it with a flush to disk, and rotate files by size.
//!
//! The writer keeps the folder and the last file open. It writes through these handles and never
//! through the path, so a line reaches only the record that the writer opened. Before each line it
//! compares the handles with the path, and refuses the line when another record is there.

use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, openat};
use nix::sys::stat::{Mode, fstatat};
use nix::unistd::{UnlinkatFlags, unlinkat};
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

/// What is left to take back of an append that did not end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unfinished {
    /// Bytes after the last line of the last file.
    Tail,
    /// The next file, which the append created.
    NewFile,
    /// The next file is gone, and the folder is not synced yet.
    FolderSync,
}

/// How much of a line a failing write leaves in the file.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Left {
    Nothing,
    Part,
    Whole,
}

/// The step of a take-back that fails.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The cut of the tail, or the removal of the new file.
    Undo,
    /// The sync of the file or of the folder.
    Sync,
}

/// Appends events to the record in one directory.
///
/// Only one writer may write to a directory at a time. The writer goes on only in the directory
/// that it opened: while another one is at the path, each append is an error and writes nothing.
#[derive(Debug)]
pub struct Writer {
    dir: PathBuf,
    max_bytes: u64,
    /// The folder that the writer opened, or that its caller opened for it. An open handle keeps
    /// the device and inode number from being given to another folder.
    folder: File,
    /// The last file, or `None` while the record has no file.
    file: Option<File>,
    /// The number of the last file, or 0 while the record has no file.
    file_no: u64,
    /// The length of the last file after its last line.
    len: u64,
    seq: u64,
    prev: String,
    /// The version of the last line, or [`MIN_VERSION`] for an empty record. An event of a lower
    /// version is refused.
    version: u64,
    /// Set before the first byte of an append and cleared when its line is synced or taken back. So
    /// it stays after a take-back that failed and after a panic, and the bytes go before the next
    /// line or read.
    unfinished: Option<Unfinished>,
    /// Makes every write fail after it wrote this much, so a test can reach the take-back.
    #[cfg(test)]
    fail_writes: Option<Left>,
    /// Makes this step of every take-back fail.
    #[cfg(test)]
    fail_take_back: Option<Step>,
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
    ///
    /// The last file is opened for writing, so a file that cannot be written is an error here. The
    /// file before an empty last file needs to be writable only when it has a torn tail. Another
    /// record that comes to the path during the call is an error too.
    pub fn open(dir: impl AsRef<Path>, max_bytes: u64) -> Result<Writer, Error> {
        let dir = dir.as_ref();
        let folder = open_folder(dir)?;
        Writer::open_in(dir, folder, max_bytes)
    }

    /// Like [`Writer::open`], in a folder that is open already. `folder` is the open folder at
    /// `dir`, from [`open_folder`].
    ///
    /// It is for a caller that locks the folder first: the lock and the writer then belong to the
    /// same folder. When another folder is at the path by now, it is an error, and that folder
    /// keeps its bytes.
    pub fn open_in(dir: impl AsRef<Path>, folder: File, max_bytes: u64) -> Result<Writer, Error> {
        let dir = dir.as_ref().to_path_buf();
        let files = record_files(&dir)?;
        let mut writer = Writer {
            dir,
            max_bytes,
            folder,
            file: None,
            file_no: files.len() as u64,
            len: 0,
            seq: 0,
            prev: ZERO_FINGERPRINT.to_string(),
            version: MIN_VERSION,
            unfinished: None,
            #[cfg(test)]
            fail_writes: None,
            #[cfg(test)]
            fail_take_back: None,
        };
        if let Some((last, older)) = files.split_last() {
            let mut file = open_file(&writer.folder, writer.file_no, OFlag::O_RDWR)?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            let whole = whole_lines(&bytes);
            writer.len = whole as u64;
            if whole < bytes.len() {
                cut(&file, writer.len)?;
                bytes.truncate(whole);
            }
            writer.file = Some(file);
            if !bytes.is_empty() {
                writer.go_on_from(last, &bytes)?;
            } else if let Some(before) = older.last() {
                // Only the last file can be empty, so the last line is in the file before it.
                let number = writer.file_no - 1;
                let mut bytes = Vec::new();
                open_file(&writer.folder, number, OFlag::O_RDONLY)?.read_to_end(&mut bytes)?;
                if whole_lines(&bytes) < bytes.len() {
                    // Only a cut needs a writable file. The length comes from the handle that is
                    // cut, because another file can have taken the name since the first open.
                    let mut file = open_file(&writer.folder, number, OFlag::O_RDWR)?;
                    bytes.clear();
                    file.read_to_end(&mut bytes)?;
                    let whole = whole_lines(&bytes);
                    if whole < bytes.len() {
                        cut(&file, whole as u64)?;
                        bytes.truncate(whole);
                    }
                }
                if bytes.is_empty() {
                    return Err(Error::Malformed {
                        file: before.clone(),
                        line: 0,
                        reason: "empty file before the last file".into(),
                    });
                }
                writer.go_on_from(before, &bytes)?;
            }
        }
        writer.check()?;
        Ok(writer)
    }

    /// Takes the chain state from the last line in `bytes`, the whole lines of the file at `path`.
    fn go_on_from(&mut self, path: &Path, bytes: &[u8]) -> Result<(), Error> {
        let body = &bytes[..bytes.len() - 1];
        let start = body.iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1);
        let line_no = body[..start].iter().filter(|&&b| b == b'\n').count() + 1;
        let raw = std::str::from_utf8(&body[start..]).map_err(|e| Error::Malformed {
            file: path.to_path_buf(),
            line: line_no,
            reason: e.to_string(),
        })?;
        let (last, seq, _) = parse_line(path, line_no, raw)?;
        self.seq = seq;
        self.version = last.version;
        self.prev = fingerprint(raw);
        Ok(())
    }

    /// Makes sure that the record at the path is the one that this writer opened, and that it ends
    /// with the writer's last line. [`Writer::append`] calls it before each line. A caller that only
    /// reads the record calls [`Writer::check_for_read`].
    ///
    /// It first takes back what an append left that did not end. Then it compares the device and
    /// inode numbers of the folder and of the last file with those at the path, and the length of the
    /// last file with the length after the last line. It is an [`Error::Io`] when they differ. A
    /// record that comes back by a rename passes again, and a copy of it does not.
    ///
    /// It is an [`Error::Io`] too when another program made the next record file. It passes again
    /// once that file is out of the folder.
    pub fn check(&mut self) -> Result<(), Error> {
        self.take_back()?;
        self.compare()
    }

    /// Like [`Writer::check`], for a caller that then only reads the record.
    ///
    /// It also passes when the take-back fails but left nothing to read after the last line, as on a
    /// file system that turned read-only before the first byte. The next file can then be there, empty
    /// and made by the writer. The take-back, with its sync, is still due before the next line.
    pub fn check_for_read(&mut self) -> Result<(), Error> {
        match self.take_back() {
            Ok(()) => self.compare(),
            Err(_) if self.ends_at_the_last_line() => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether the record at the path is the writer's and has no byte after the last line.
    fn ends_at_the_last_line(&self) -> bool {
        // The comparison leaves out a next file that an unfinished append made.
        let next = self.dir.join(file_name(self.file_no + 1));
        self.compare().is_ok()
            && (self.unfinished != Some(Unfinished::NewFile)
                || fs::metadata(next).is_ok_and(|next| next.len() == 0))
    }

    /// Compares the open folder and the last file with the path, then looks for a next file, as
    /// [`Writer::check`] says.
    fn compare(&self) -> Result<(), Error> {
        let there = fs::metadata(&self.dir).map_err(|e| {
            let text = format!("the record folder cannot be read: {e}: put it back. {RESTART}");
            io::Error::new(e.kind(), text)
        })?;
        if !same(&there, &self.folder.metadata()?) {
            return Err(other_record("another folder is in the place of the record"));
        }
        if let Some(file) = &self.file {
            let there = fs::metadata(self.dir.join(file_name(self.file_no))).map_err(|e| {
                let text =
                    format!("the last record file cannot be read: {e}: put it back. {RESTART}");
                io::Error::new(e.kind(), text)
            })?;
            if !same(&there, &file.metadata()?) {
                return Err(other_record(
                    "another file is in the place of the last record file",
                ));
            }
            if there.len() != self.len {
                return Err(other_record("another program changed the last record file"));
            }
        }
        // This look comes last. When the last file changed too, a second writer can have made the
        // next file with lines of this record, so nobody should move it out.
        // The writer's own new file is still there when its removal failed.
        if self.unfinished != Some(Unfinished::NewFile) {
            let next = file_name(self.file_no + 1);
            // Any entry with the name counts, also a link with no target: the append refuses it too.
            match fstatat(&self.folder, next.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
                Err(Errno::ENOENT) => {}
                Ok(_) => return Err(next_file_there(&next)),
                Err(e) => return Err(io::Error::from(e).into()),
            }
        }
        Ok(())
    }

    /// Appends one event and returns the fingerprint of its line.
    ///
    /// It returns `Ok` only after the line is written and synced to disk, so an error means
    /// that the caller must not start the action. On an error it takes back what it wrote and keeps
    /// its chain state, so the next append retries from the same `seq` and fingerprint. When the
    /// take-back fails too, the next [`Writer::append`] or [`Writer::check`] does it first.
    ///
    /// Before it writes, it refuses an event whose version is outside [`MIN_VERSION`] to
    /// [`crate::VERSION`], whose kind does not exist in its version or does not allow its state
    /// there ([`Error::StateNotAllowed`]), and an event whose version is lower than the version
    /// of the last line ([`Error::VersionLowered`]). Then it refuses another record at the path, as
    /// [`Writer::check`] does.
    pub fn append(&mut self, event: &Event) -> Result<String, Error> {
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
        self.check()?;
        self.write(event)
    }

    /// Writes the line of an event that may go into the record. It uses only the open handles, so a
    /// folder that comes to the path after the comparison gets nothing.
    fn write(&mut self, event: &Event) -> Result<String, Error> {
        let seq = self.seq + 1;
        let mut line = event.to_line(seq, &self.prev);
        let prev = fingerprint(&line);
        line.push('\n');
        let bytes = line.len() as u64;

        let is_full = self.len > 0 && self.len.saturating_add(bytes) > self.max_bytes;
        let new_file = if self.file.is_none() || is_full {
            let flags = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL;
            let file = open_file(&self.folder, self.file_no + 1, flags).map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    next_file_there(&file_name(self.file_no + 1))
                } else {
                    e.into()
                }
            })?;
            // Only now is the file the writer's own. A file that was there stays.
            self.unfinished = Some(Unfinished::NewFile);
            Some(file)
        } else {
            self.unfinished = Some(Unfinished::Tail);
            None
        };
        if let Err(e) = self.write_line(new_file.as_ref(), line.as_bytes()) {
            return Err(match self.take_back() {
                Ok(()) => e.into(),
                Err(back) => {
                    io::Error::other(format!("{e}; taking the line back failed: {back}")).into()
                }
            });
        }
        self.unfinished = None;
        if let Some(file) = new_file {
            self.file = Some(file);
            self.file_no += 1;
            self.len = 0;
        }
        self.len += bytes;
        self.seq = seq;
        self.version = event.version;
        self.prev.clone_from(&prev);
        Ok(prev)
    }

    /// The `seq` of the last line of the record: the line that the last append wrote, or the
    /// last line that [`Writer::open`] found. 0 for an empty record.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The fingerprint of the last line, or 64 zeros for an empty record.
    pub fn fingerprint(&self) -> &str {
        &self.prev
    }

    /// Writes the line to the new file, or else to the last one, and syncs it.
    fn write_line(&self, new_file: Option<&File>, line: &[u8]) -> io::Result<()> {
        let Some(mut file) = new_file.or(self.file.as_ref()) else {
            return Err(io::Error::other("the record has no open file"));
        };
        #[cfg(test)]
        if let Some(left) = self.fail_writes {
            let bytes = match left {
                Left::Nothing => 0,
                Left::Part => line.len() / 2,
                Left::Whole => line.len(),
            };
            file.write_all(&line[..bytes])?;
            return Err(io::Error::other("write failed for the test"));
        }
        file.write_all(line)?;
        file.sync_data()?;
        // The first line of a file: sync the folder too, so the entry of the file is on disk.
        if new_file.is_some() || self.len == 0 {
            self.folder.sync_all()?;
        }
        Ok(())
    }

    /// Takes back what an append left that did not end, so the record ends with the last line that
    /// was acknowledged. The mark goes only when the last step worked.
    fn take_back(&mut self) -> io::Result<()> {
        match self.unfinished {
            None => return Ok(()),
            Some(Unfinished::Tail) => {
                if let Some(file) = &self.file {
                    // `set_len` would make a shorter file longer.
                    if file.metadata()?.len() < self.len {
                        return Err(io::Error::other(refusal(
                            "another program made the last record file shorter",
                        )));
                    }
                    #[cfg(test)]
                    self.fail_step(Step::Undo)?;
                    file.set_len(self.len)?;
                    #[cfg(test)]
                    self.fail_step(Step::Sync)?;
                    file.sync_all()?;
                }
            }
            Some(Unfinished::NewFile) => {
                #[cfg(test)]
                self.fail_step(Step::Undo)?;
                let name = file_name(self.file_no + 1);
                match unlinkat(&self.folder, name.as_str(), UnlinkatFlags::NoRemoveDir) {
                    Ok(()) | Err(Errno::ENOENT) => {}
                    Err(e) => return Err(e.into()),
                }
                // From here on, a file with this name is another program's, so it is not removed.
                self.unfinished = Some(Unfinished::FolderSync);
                self.sync_removal()?;
            }
            Some(Unfinished::FolderSync) => self.sync_removal()?,
        }
        self.unfinished = None;
        Ok(())
    }

    /// Syncs the folder after the removal of a new file.
    fn sync_removal(&self) -> io::Result<()> {
        #[cfg(test)]
        self.fail_step(Step::Sync)?;
        self.folder.sync_all()
    }

    #[cfg(test)]
    fn fail_step(&self, step: Step) -> io::Result<()> {
        if self.fail_take_back == Some(step) {
            return Err(io::Error::other("take-back failed for the test"));
        }
        Ok(())
    }
}

/// Whether both are the same file or folder.
fn same(a: &Metadata, b: &Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

/// What a restart needs. A start creates a missing folder and takes an empty record, and its state
/// comes from the record alone.
const RESTART: &str = "Restart the gateway only with the complete record at the path: a start \
                       without it loses the stop state, the approvals and the unfinished fixes";

/// The text of a refusal, with what a person can do.
fn refusal(what: &str) -> String {
    format!("{what}: put the right one back. {RESTART}")
}

/// The refusal of a record that is not the writer's.
fn other_record(what: &str) -> Error {
    Error::Io(io::Error::other(refusal(what)))
}

/// The refusal of a next record file that the writer did not make. The writer goes on once the file
/// is moved. A start takes the file as the last one of the record and can cut it, so the text warns
/// against a restart.
fn next_file_there(name: &str) -> Error {
    Error::Io(io::Error::other(format!(
        "another program made the next record file {name}: move it out of the record folder. Do not \
         restart the gateway while the file is there: a start reads it as part of the record"
    )))
}

/// Opens the record file with this number in the open folder, for appending. A file that it creates
/// gets the mode 0666 under the umask, as [`fs::OpenOptions`] gives it.
fn open_file(folder: &File, number: u64, flags: OFlag) -> io::Result<File> {
    let flags = flags | OFlag::O_APPEND | OFlag::O_CLOEXEC;
    let mode = Mode::from_bits_truncate(0o666);
    let file = openat(folder, file_name(number).as_str(), flags, mode)?;
    Ok(File::from(file))
}

/// The length of the whole lines of a file with these bytes. What follows is a torn tail.
fn whole_lines(bytes: &[u8]) -> usize {
    bytes.iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1)
}

/// Cuts a file, open for writing, to this length.
fn cut(file: &File, len: u64) -> io::Result<()> {
    file.set_len(len)?;
    file.sync_all()
}

/// Opens the folder of a record for [`Writer::open_in`], and creates it and its missing parents.
/// Every new directory entry is on disk when it returns.
pub fn open_folder(dir: impl AsRef<Path>) -> Result<File, Error> {
    let dir = dir.as_ref();
    create_dirs(dir)?;
    Ok(File::open(dir)?)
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
    use std::path::{Path, PathBuf};

    use serde_json::json;

    use super::{Left, Step, Unfinished, Writer, fingerprint, open_folder};
    use crate::{Event, Kind, State, VERSION, ZERO_FINGERPRINT, file_name, read_all, verify_chain};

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

    /// A new temporary folder, which the caller removes, and the path of a record in it.
    fn temp(name: &str) -> (PathBuf, PathBuf) {
        let tmp = std::env::temp_dir().join(format!(
            "evidence-writer-unit-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir(&tmp).unwrap();
        let dir = tmp.join("record");
        (tmp, dir)
    }

    /// The names and the bytes of the files in a folder.
    fn content(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .map(|path| (path.clone(), fs::read(path).unwrap()))
            .collect();
        files.sort();
        files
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
        w.fail_writes = Some(Left::Part);
        assert!(w.append(&event("c")).is_err());
        w.fail_writes = None;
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
        w.fail_writes = Some(Left::Part);
        assert!(w.append(&event(&"b".repeat(1500))).is_err());
        w.fail_writes = None;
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

    /// A caller locks the open folder before the writer uses it, so another one can come in between.
    #[test]
    fn a_folder_that_comes_before_the_open_keeps_its_bytes() {
        let (tmp, dir) = temp("swap-before-open");
        let other = tmp.join("other");
        // The lengths differ, so a cut at the length of the wrong file shows.
        for (record, lines) in [(&dir, 3), (&other, 1)] {
            let mut w = Writer::open(record, 1 << 20).unwrap();
            for _ in 0..lines {
                w.append(&event("a")).unwrap();
            }
            let mut f = OpenOptions::new()
                .append(true)
                .open(record.join(file_name(1)))
                .unwrap();
            f.write_all(br#"{"v":1,"insta"#).unwrap();
            fs::write(record.join(file_name(2)), b"").unwrap();
        }

        let folder = open_folder(&dir).unwrap();
        let moved = tmp.join("moved");
        fs::rename(&dir, &moved).unwrap();
        fs::rename(&other, &dir).unwrap();
        let before = content(&dir);
        assert!(Writer::open_in(&dir, folder, 1 << 20).is_err());
        assert!(content(&dir) == before, "the other record changed");
        assert_eq!(read_all(&moved).unwrap().len(), 3);
        fs::remove_dir_all(&tmp).unwrap();
    }

    /// The comparison and the write are two steps, so a folder can be swapped between them.
    #[test]
    fn a_swap_after_the_comparison_reaches_only_the_right_record() {
        // In a small file size, the line goes to a new file.
        for (max_bytes, files) in [(1 << 20, 1), (1, 2)] {
            let (tmp, dir) = temp(&format!("swap-{files}"));
            let mut w = Writer::open(&dir, max_bytes).unwrap();
            w.append(&event("a")).unwrap();
            w.check().unwrap();
            let moved = tmp.join("moved");
            fs::rename(&dir, &moved).unwrap();
            let mut other = Writer::open(&dir, max_bytes).unwrap();
            other.append(&event("other")).unwrap();
            let before = content(&dir);

            let good = w.write(&event("b")).unwrap();
            assert_eq!(content(&dir), before);
            assert_eq!(content(&moved).len(), files);
            assert_eq!(verify_chain(&moved).unwrap(), good);
            fs::remove_dir_all(&tmp).unwrap();
        }
    }

    /// Bytes that could not be taken back are in no later line and in no read.
    #[test]
    fn a_take_back_that_failed_is_done_before_the_next_line() {
        for max_bytes in [1 << 20, 1] {
            for left in [Left::Part, Left::Whole] {
                for step in [Step::Undo, Step::Sync] {
                    let (tmp, dir) = temp(&format!("take-back-{max_bytes}-{left:?}-{step:?}"));
                    let mut w = Writer::open(&dir, max_bytes).unwrap();
                    let first = w.append(&event("a")).unwrap();
                    let whole = content(&dir);
                    w.fail_writes = Some(left);
                    w.fail_take_back = Some(step);
                    assert!(w.append(&event("b")).is_err());
                    assert_eq!(content(&dir) == whole, step == Step::Sync);
                    // Until the take-back works, there is no line.
                    w.fail_writes = None;
                    assert!(w.append(&event("b")).is_err());
                    assert!(w.check().is_err());
                    // A read goes on only when nothing but the sync is left.
                    assert_eq!(w.check_for_read().is_ok(), step == Step::Sync);
                    assert!(w.unfinished.is_some());
                    assert_eq!((w.seq(), w.fingerprint()), (1, first.as_str()));

                    w.fail_take_back = None;
                    if left == Left::Part {
                        w.check().unwrap();
                        assert_eq!(content(&dir), whole);
                    }
                    let good = w.append(&event("c")).unwrap();
                    let lines = read_all(&dir).unwrap();
                    assert_eq!(lines.len(), 2);
                    assert_eq!(lines[1]["target"], "c");
                    assert_eq!(verify_chain(&dir).unwrap(), good);
                    fs::remove_dir_all(&tmp).unwrap();
                }
            }
        }
    }

    /// A file system that turned read-only fails the write before its first byte, and the take-back.
    #[test]
    fn a_read_goes_on_when_nothing_is_left_to_cut() {
        for max_bytes in [1 << 20, 1] {
            let (tmp, dir) = temp(&format!("read-only-{max_bytes}"));
            let mut w = Writer::open(&dir, max_bytes).unwrap();
            let first = w.append(&event("a")).unwrap();
            w.fail_writes = Some(Left::Nothing);
            w.fail_take_back = Some(Step::Undo);
            for _ in 0..2 {
                assert!(w.append(&event("b")).is_err());
                assert!(w.check().is_err());
                w.check_for_read().unwrap();
                assert_eq!(verify_chain(&dir).unwrap(), first);
                // The read leaves the take-back to the next line.
                assert!(w.unfinished.is_some());
            }
            // Another folder is refused for a read too.
            let moved = tmp.join("moved");
            fs::rename(&dir, &moved).unwrap();
            fs::create_dir(&dir).unwrap();
            assert!(w.check_for_read().is_err());
            fs::remove_dir(&dir).unwrap();
            fs::rename(&moved, &dir).unwrap();

            (w.fail_writes, w.fail_take_back) = (None, None);
            let good = w.append(&event("b")).unwrap();
            assert_eq!(read_all(&dir).unwrap().len(), 2);
            assert_eq!(verify_chain(&dir).unwrap(), good);
            fs::remove_dir_all(&tmp).unwrap();
        }
    }

    /// A start with a missing or empty folder begins a new record, so each text names the condition.
    #[test]
    fn a_refusal_says_what_a_restart_needs() {
        let (tmp, dir) = temp("restart-text");
        let mut w = Writer::open(&dir, 1 << 20).unwrap();
        w.append(&event("a")).unwrap();
        let file = dir.join(file_name(1));
        let refused = |w: &mut Writer, what: &str| {
            let error = w.check().unwrap_err().to_string();
            assert!(error.contains(what), "{error}");
            assert!(error.contains("only with the complete record"), "{error}");
        };

        let moved = tmp.join("moved");
        fs::rename(&dir, &moved).unwrap();
        refused(&mut w, "the record folder cannot be read");
        fs::create_dir(&dir).unwrap();
        refused(&mut w, "another folder");
        fs::remove_dir(&dir).unwrap();
        fs::rename(&moved, &dir).unwrap();

        fs::rename(&file, &moved).unwrap();
        refused(&mut w, "the last record file cannot be read");
        fs::rename(&moved, &file).unwrap();

        w.fail_writes = Some(Left::Part);
        w.fail_take_back = Some(Step::Undo);
        assert!(w.append(&event("b")).is_err());
        w.fail_take_back = None;
        OpenOptions::new()
            .write(true)
            .open(&file)
            .unwrap()
            .set_len(10)
            .unwrap();
        refused(&mut w, "shorter");
        fs::remove_dir_all(&tmp).unwrap();
    }

    /// A new file that is gone is not removed again, because its name can be another program's.
    #[test]
    fn a_file_that_came_after_the_take_back_stays() {
        let (tmp, dir) = temp("take-back-other");
        let mut w = Writer::open(&dir, 1).unwrap();
        w.append(&event("a")).unwrap();
        w.fail_writes = Some(Left::Whole);
        w.fail_take_back = Some(Step::Sync);
        assert!(w.append(&event("b")).is_err());
        assert_eq!(w.unfinished, Some(Unfinished::FolderSync));
        (w.fail_writes, w.fail_take_back) = (None, None);

        let next = dir.join(file_name(2));
        fs::write(&next, b"another program").unwrap();
        for _ in 0..2 {
            let error = w.append(&event("b")).unwrap_err().to_string();
            assert!(error.contains("made the next record file"), "{error}");
            assert_eq!(fs::read(&next).unwrap(), b"another program");
        }
        fs::remove_file(&next).unwrap();
        let good = w.append(&event("b")).unwrap();
        assert_eq!(verify_chain(&dir).unwrap(), good);
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn a_take_back_never_makes_a_file_longer() {
        let (tmp, dir) = temp("take-back-short");
        let mut w = Writer::open(&dir, 1 << 20).unwrap();
        w.append(&event("a")).unwrap();
        w.append(&event("b")).unwrap();
        w.fail_writes = Some(Left::Part);
        w.fail_take_back = Some(Step::Undo);
        assert!(w.append(&event("c")).is_err());
        (w.fail_writes, w.fail_take_back) = (None, None);
        let file = OpenOptions::new()
            .write(true)
            .open(dir.join(file_name(1)))
            .unwrap();
        file.set_len(10).unwrap();
        let error = w.append(&event("c")).unwrap_err().to_string();
        assert!(error.contains("shorter"), "{error}");
        assert_eq!(file.metadata().unwrap().len(), 10);
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn the_fingerprint_is_that_of_the_last_line() {
        let (tmp, dir) = temp("fingerprint");
        let mut w = Writer::open(&dir, 1 << 20).unwrap();
        assert_eq!(w.fingerprint(), ZERO_FINGERPRINT);
        let first = w.append(&event("a")).unwrap();
        assert_eq!(w.fingerprint(), first);
        w.fail_writes = Some(Left::Whole);
        assert!(w.append(&event("b")).is_err());
        assert_eq!(w.fingerprint(), first);
        assert_eq!(Writer::open(&dir, 1 << 20).unwrap().fingerprint(), first);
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
