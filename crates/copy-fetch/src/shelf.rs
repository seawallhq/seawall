//! The shelf: one folder for each copy, below a folder that one run at a time holds.
//!
//! A shelf is whole when it has a `report`. A file gets its name only when its content is right, and
//! the report comes last. crates/copy-fetch/README.md gives the layout.

use std::fs::{self, DirEntry, TryLockError};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use ring::digest::{Context, SHA256};

use crate::lists::File;

const LOCK: &str = "lock";
const REQUEST: &str = "request";
const REPORT: &str = "report";

/// The folder of all shelves, locked for this run. The kernel frees the lock with the process.
pub struct Shelves {
    root: PathBuf,
    lock: fs::File,
}

impl Drop for Shelves {
    /// Closing the file is not enough while a process that is just starting has a copy of it.
    fn drop(&mut self) {
        let _ = self.lock.unlock();
    }
}

/// What a request finds.
pub enum Begun {
    /// The shelf is whole and of the same request: its report.
    Whole(Vec<u8>),
    /// The shelf has no report, and only files of the same request.
    Open(Shelf),
}

/// The shelf of one copy.
pub struct Shelf {
    folder: PathBuf,
}

/// Why a file is not on the shelf.
#[derive(Debug)]
pub enum StoreError<E> {
    /// Where the content comes from gave an error.
    Source(E),
    /// The content is not the signed one.
    Content,
    /// The file system failed.
    Shelf(String),
}

fn named<T>(what: &str, result: io::Result<T>) -> Result<T, String> {
    result.map_err(|error| format!("the shelf: {what}: {error}"))
}

/// The result of a removal, where a thing that is not there is no error.
fn gone(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

fn sync(folder: &Path) -> io::Result<()> {
    fs::File::open(folder)?.sync_all()
}

/// Syncs a folder and every folder in it.
fn sync_all(folder: &Path) -> io::Result<()> {
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sync_all(&entry.path())?;
        }
    }
    sync(folder)
}

/// The bytes of a file, or `None` when there is none.
fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The name of a file until its content is there and right.
fn part_of(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".part");
    PathBuf::from(name)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Writes a file, syncs it and gives it its name.
fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let part = part_of(path);
    let mut file = fs::File::create(&part)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&part, path)
}

impl Shelves {
    /// Takes the lock of the folder. It never waits for another run.
    pub fn open(root: &Path) -> Result<Self, String> {
        let lock = fs::File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join(LOCK));
        let lock = named(LOCK, lock)?;
        match lock.try_lock() {
            Ok(()) => Ok(Shelves {
                root: root.to_owned(),
                lock,
            }),
            Err(TryLockError::WouldBlock) => Err("busy".to_owned()),
            Err(TryLockError::Error(error)) => named(LOCK, Err(error)),
        }
    }

    /// Removes the shelf of a copy. The report goes first, so a removal that is cut short leaves a
    /// shelf that is not whole.
    pub fn remove(&self, copy: &str) -> Result<(), String> {
        let shelf = self.shelf(copy);
        if named(copy, shelf.folder.try_exists())? {
            shelf.drop_report()?;
            shelf.empty()?;
            named(copy, fs::remove_dir(&shelf.folder))?;
            named(copy, sync(&self.root))?;
        }
        Ok(())
    }

    /// The shelf of a copy for a request. The files of another request go first, and those of the
    /// same one stay.
    pub fn begin(&self, copy: &str, request: &[u8]) -> Result<Begun, String> {
        let shelf = self.shelf(copy);
        named(copy, fs::create_dir_all(&shelf.folder))?;
        named(copy, sync(&self.root))?;
        let same = named(REQUEST, read(&shelf.folder.join(REQUEST)))?.as_deref() == Some(request);
        if same && let Some(report) = named(REPORT, read(&shelf.folder.join(REPORT)))? {
            return Ok(Begun::Whole(report));
        }
        shelf.drop_report()?;
        if !same {
            shelf.empty()?;
        }
        named(REQUEST, write(&shelf.folder.join(REQUEST), request))?;
        named(REQUEST, sync(&shelf.folder))?;
        Ok(Begun::Open(shelf))
    }

    fn shelf(&self, copy: &str) -> Shelf {
        Shelf {
            folder: self.root.join(copy),
        }
    }
}

impl Shelf {
    fn drop_report(&self) -> Result<(), String> {
        named(REPORT, gone(fs::remove_file(self.folder.join(REPORT))))?;
        named(REPORT, sync(&self.folder))
    }

    /// Removes everything, `request` last, so that a removal that is cut short is done again.
    fn empty(&self) -> Result<(), String> {
        let remove = |entry: DirEntry| {
            if entry.file_type()?.is_dir() {
                fs::remove_dir_all(entry.path())
            } else {
                fs::remove_file(entry.path())
            }
        };
        let removed = || {
            for entry in fs::read_dir(&self.folder)? {
                let entry = entry?;
                if entry.file_name() != REQUEST {
                    remove(entry)?;
                }
            }
            sync(&self.folder)?;
            gone(fs::remove_file(self.folder.join(REQUEST)))?;
            sync(&self.folder)
        };
        named("an old file", removed())
    }

    /// The path of a file of the shelf, whose folder is made.
    fn place(&self, path: &str) -> io::Result<PathBuf> {
        let path = self.folder.join(path);
        if let Some(folder) = path.parent() {
            fs::create_dir_all(folder)?;
        }
        Ok(path)
    }

    /// Writes a small file whose content was checked.
    pub fn write(&self, path: &str, bytes: &[u8]) -> Result<(), String> {
        named(
            path,
            self.place(path).and_then(|place| write(&place, bytes)),
        )
    }

    /// Opens a file of the shelf.
    pub fn open(&self, path: &str) -> Result<fs::File, String> {
        named(path, fs::File::open(self.folder.join(path)))
    }

    /// Whether the shelf has the file with its signed content.
    pub fn has(&self, path: &str, signed: &File) -> Result<bool, String> {
        let same = || -> io::Result<bool> {
            let mut file = match fs::File::open(self.folder.join(path)) {
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
                file => file?,
            };
            if file.metadata()?.len() != signed.size {
                return Ok(false);
            }
            let mut digest = Context::new(&SHA256);
            let mut buffer = vec![0; 64 * 1024];
            loop {
                match file.read(&mut buffer)? {
                    0 => return Ok(hex(digest.finish().as_ref()) == signed.sha256),
                    n => digest.update(&buffer[..n]),
                }
            }
        };
        named(path, same())
    }

    /// Gives a file of the shelf a second name.
    pub fn link(&self, from: &str, to: &str) -> Result<(), String> {
        let link = || {
            let to = self.place(to)?;
            let part = part_of(&to);
            gone(fs::remove_file(&part))?;
            fs::hard_link(self.folder.join(from), &part)?;
            fs::rename(&part, &to)?;
            // Without this, two names of one file leave the first name of the link.
            gone(fs::remove_file(&part))
        };
        named(to, link())
    }

    /// Puts a file on the shelf when `fill` gives its signed content.
    pub fn store<E>(
        &self,
        path: &str,
        signed: &File,
        fill: impl FnOnce(&mut dyn Write) -> Result<(), E>,
    ) -> Result<(), StoreError<E>> {
        let machine = |error| StoreError::Shelf(format!("the shelf: {path}: {error}"));
        let place = self.place(path).map_err(machine)?;
        let part = part_of(&place);
        let mut content = Content {
            file: fs::File::create(&part).map_err(machine)?,
            digest: Context::new(&SHA256),
            size: 0,
            failed: None,
        };
        let filled = fill(&mut content);
        let result = match (content.failed.take(), filled) {
            (Some(error), _) => Err(machine(error)),
            (None, Err(error)) => Err(StoreError::Source(error)),
            (None, Ok(())) => {
                let sha256 = hex(content.digest.finish().as_ref());
                if content.size == signed.size && sha256 == signed.sha256 {
                    let synced = content.file.sync_all();
                    synced
                        .and_then(|()| fs::rename(&part, &place))
                        .map_err(machine)
                } else {
                    Err(StoreError::Content)
                }
            }
        };
        if result.is_err() {
            // The next run writes over one that stays.
            let _ = fs::remove_file(&part);
        }
        result
    }

    /// Writes the report, after everything else is safe on the disk.
    pub fn finish(self, report: &[u8]) -> Result<(), String> {
        let finish = || {
            sync_all(&self.folder)?;
            write(&self.folder.join(REPORT), report)?;
            sync(&self.folder)
        };
        named(REPORT, finish())
    }
}

/// A new file with its size and its checksum. It remembers its own error, which a download would
/// report like one of the network.
struct Content {
    file: fs::File,
    digest: Context,
    size: u64,
    failed: Option<io::Error>,
}

impl Write for Content {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self.file.write_all(bytes) {
            Ok(()) => {
                self.digest.update(bytes);
                self.size += bytes.len() as u64;
                Ok(bytes.len())
            }
            Err(error) => {
                let kind = error.kind();
                self.failed = Some(error);
                Err(kind.into())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
