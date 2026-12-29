//! The installer: carries out the steps of the chosen parts, one run at a time.

use std::fs::{self, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use protocol::recipe::HELPER_PATH;
use protocol::setup_file::READ_ACCOUNT;
use protocol::tables::UNITS_DIR;

use crate::Stop;
use crate::look::{Look, Sources, group_id};
use crate::parts::{HELPER_MODE, KEY_FILE, KEY_FILE_MODE, PARTS, Part, Step, UNIT_MODE, Unit};
use crate::system::System;

/// The file that a run locks. It stays until the server starts again.
pub const LOCK_FILE: &str = "/run/seawall-setup.lock";
/// The start of the name of each file that is not whole yet.
pub const TEMPORARY: &str = ".seawall-setup-";

/// Takes the lock that keeps a second run out. It lasts as long as the file is open, and the system
/// frees it when this process ends.
pub fn lock<S: System>(system: &S) -> Result<File, Stop> {
    let path = system.path(LOCK_FILE);
    let failed = |e: io::Error| Stop::new("io_error", format!("{LOCK_FILE}: {e}"));
    let made = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path);
    let file = match made {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let named = fs::symlink_metadata(&path).map_err(failed)?;
            let file = OpenOptions::new().write(true).open(&path).map_err(failed)?;
            let opened = file.metadata().map_err(failed)?;
            if (opened.dev(), opened.ino()) != (named.dev(), named.ino()) {
                return Err(failed(io::Error::other("it is a link")));
            }
            file
        }
        made => made.map_err(failed)?,
    };
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(Stop::new(
            "setup_running",
            "another run of this program installs now. Nothing was changed. Wait for its end.",
        )),
        Err(TryLockError::Error(e)) => Err(failed(e)),
    }
}

/// Installs the parts at these places of [`PARTS`]: takes the lock, looks once more, carries out what is
/// still to do, and makes the calls of each part. `say` gets a line for each step.
pub fn install<S: System>(
    system: &S,
    sources: &Sources,
    chosen: &[usize],
    say: &mut dyn FnMut(&str),
) -> Result<(), Stop> {
    let _lock = lock(system)?;
    let look = Look::new(system, sources)?;
    let mut changed = false;
    for &at in chosen {
        let part = &PARTS[at];
        if look.installed(at) {
            say(&format!("{}: it is there already", part.title));
            continue;
        }
        remove_temporary(system, part).map_err(|e| stopped(part, &e.to_string(), changed))?;
        for step in look.to_do(at) {
            carry_out(system, sources, step).map_err(|e| stopped(part, &e, changed))?;
            changed = true;
            for line in step.list() {
                say(&format!("done: {line}"));
            }
        }
    }
    call(system, chosen, say)
}

fn stopped(part: &Part, error: &str, changed: bool) -> Stop {
    let before = if changed {
        "The steps with \"done\" above stay. "
    } else {
        ""
    };
    let text = format!(
        "\"{}\" is not whole: {error}. {before}Repair the cause and start this program again: it \
         goes on where it stopped. Or take the part back with the UNDO of its commands.",
        part.title
    );
    Stop::new("step_failed", text)
}

/// Makes one call for each reader of the parts, as the account of the key does it.
fn call<S: System>(system: &S, chosen: &[usize], say: &mut dyn FnMut(&str)) -> Result<(), Stop> {
    let mut failed = Vec::new();
    for words in chosen.iter().flat_map(|&at| PARTS[at].calls) {
        match system.run("runuser", &call_words(words)) {
            Ok(_) => say(&format!("works: the read of {}", words.join(" "))),
            Err(e) => failed.push(e),
        }
    }
    if failed.is_empty() {
        return Ok(());
    }
    let text = format!(
        "the parts are installed and stay, but a read failed: {}. \"journalctl -u 'seawall-*'\" \
         shows more.",
        failed.join("; ")
    );
    Err(Stop::new("call_failed", text))
}

/// The words of `runuser` for a call of the helper as the account of the key.
pub fn call_words(fact: &[&'static str]) -> Vec<&'static str> {
    let call = ["-u", READ_ACCOUNT, "--", HELPER_PATH, "ask", "inspect"];
    [&call, fact].concat()
}

/// The words of each call of `systemctl` that starts the sockets, now and with each start of the server.
/// A start does nothing for a socket that runs, also when its file is gone or its unit is new, so this
/// is a restart. `enable` makes the start links and comes last, so a run that ends before it leaves no
/// link after new units, and the look sees that the step is still to do.
pub fn enable_calls(units: &[Unit]) -> [Vec<String>; 3] {
    let with_sockets = |verb: &str| {
        let sockets = units.iter().map(Unit::socket_file);
        std::iter::once(verb.to_string()).chain(sockets).collect()
    };
    [
        vec!["daemon-reload".to_string()],
        with_sockets("restart"),
        with_sockets("enable"),
    ]
}

/// Removes what an interrupted run left. Only the run that holds the lock comes here.
fn remove_temporary<S: System>(system: &S, part: &Part) -> io::Result<()> {
    for folder in part.written_folders() {
        let entries = match fs::read_dir(system.path(folder)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            entries => entries?,
        };
        for entry in entries {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with(TEMPORARY) {
                fs::remove_file(entry.path())?;
            }
        }
    }
    Ok(())
}

fn carry_out<S: System>(system: &S, sources: &Sources, step: &Step) -> Result<(), String> {
    let write = |path: &str, bytes: &[u8], group: &str, mode: u32| {
        write_file(system, path, bytes, group, mode).map_err(|e| format!("{path}: {e}"))
    };
    match step {
        Step::Folders(folders, group, mode) => folders.iter().try_for_each(|folder| {
            make_folder(system, folder, group, *mode).map_err(|e| format!("{folder}: {e}"))
        }),
        Step::Account(account) => system.run("useradd", &account.words()).map(drop),
        Step::Helper => write(HELPER_PATH, &sources.helper, "root", HELPER_MODE),
        Step::Units(units) => {
            for link in units.iter().map(Unit::start_link) {
                match fs::remove_file(system.path(&link)) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    removed => removed.map_err(|e| format!("{link}: {e}"))?,
                }
            }
            units
                .iter()
                .flat_map(Unit::files)
                .try_for_each(|(name, text)| {
                    write(
                        &format!("{UNITS_DIR}/{name}"),
                        text.as_bytes(),
                        "root",
                        UNIT_MODE,
                    )
                })
        }
        Step::Enable(units) => enable_calls(units).iter().try_for_each(|words| {
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            system.run("systemctl", &words).map(drop)
        }),
        Step::KeyFile => {
            let line = format!("{}\n", sources.setup.authorized_key());
            write(KEY_FILE, line.as_bytes(), READ_ACCOUNT, KEY_FILE_MODE)
        }
    }
}

/// Makes a folder of root, or gives the one that is there its group and its mode.
fn make_folder<S: System>(system: &S, path: &str, group: &str, mode: u32) -> io::Result<()> {
    let gid = group_id(system, group)?;
    let path = system.path(path);
    match fs::create_dir(&path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        made => made?,
    }
    system.own(&path, 0, gid)?;
    fs::set_permissions(&path, Permissions::from_mode(mode))
}

/// Writes a file of root under a temporary name and gives it its own name when it is whole. An error
/// removes the temporary file.
pub fn write_file<S: System>(
    system: &S,
    path: &str,
    bytes: &[u8],
    group: &str,
    mode: u32,
) -> io::Result<()> {
    let gid = group_id(system, group)?;
    let target = system.path(path);
    let (Some(folder), Some(name)) = (target.parent(), target.file_name()) else {
        return Err(io::Error::other("the path names no file"));
    };
    let temporary = folder.join(format!("{TEMPORARY}{}", name.to_string_lossy()));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let written = fill(system, file, &temporary, bytes, gid, mode)
        .and_then(|()| fs::rename(&temporary, &target));
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written?;
    File::open(folder)?.sync_all()
}

fn fill<S: System>(
    system: &S,
    mut file: File,
    path: &Path,
    bytes: &[u8],
    gid: u32,
    mode: u32,
) -> io::Result<()> {
    file.write_all(bytes)?;
    system.own(path, 0, gid)?;
    file.set_permissions(Permissions::from_mode(mode))?;
    file.sync_all()
}
