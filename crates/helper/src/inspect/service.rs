//! The host of the check service, which has no right that another account does not have.
//!
//! It looks as its own account first, so links and open files work as everywhere else. Only after
//! "permission denied" does it ask the file reader or the SSH reader, for a path of the closed list of
//! that reader. For any other closed path, the fact cannot be read. A closed file never looks like one that is missing, and a
//! closed folder never looks like an empty one. A path behind an automount that is not mounted is neither:
//! the own look refuses it, and no reader is asked for it.
//!
//! The entries of a closed folder come from one answer of the reader, which the host keeps for one
//! fact. The second look at an entry, such as the one for its mode, reads the same answer.
//!
//! It never runs `sshd` or `nft` itself, because `nft` of Ubuntu 20.04 without its right prints no rules
//! and exits 0. The SSH reader and the firewall reader run them, and this host gets what they printed.
//!
//! The facts of [`needs_root`] are not read here. The root service reads them, because some of them give
//! a wrong value without rights and no error.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime};

use protocol::batch::{DEADLINE_SECONDS, FACTS_SECONDS};
use protocol::facts::Fact;
use protocol::parse::approvers::ApproversError;
use protocol::release::Family;
use protocol::tables::{Program, needs_root};

use super::{Cannot, Host, RealHost, batch_on, run_on};
use crate::BatchEntry;
use crate::fsops::{self, FsError, Kind, Loops, Meta};
use crate::program_reader;
use crate::reader::{self, Entries, List};
use crate::run::{Output, RunError};
use crate::way_in::{Call, SOCKET_DIR, Service, ask_inner};

/// The most time for one closed file or folder.
const READER_WAIT: Duration = Duration::from_secs(10);

/// The folders that systemd changes inside a service. What the check service sees there is not what
/// the target has.
const CHANGED: [&str; 2] = ["/run/credentials", "/run/systemd/incoming"];

/// The most links that the search for the closed folder of a path follows. A longer chain is a path that
/// cannot be read.
const MAX_LINKS: usize = 8;

/// Reads the fact in the check service.
pub fn run<T: AsRef<str>>(fact: Fact, arguments: &[T]) -> Result<String, Cannot> {
    let own = RealHost::new();
    run_single(&CheckHost::new(&own, &ask), fact, arguments)
}

/// Reads one fact outside a batch. Only a `scan` gets the longer time.
fn run_single<T: AsRef<str>>(
    host: &CheckHost,
    fact: Fact,
    arguments: &[T],
) -> Result<String, Cannot> {
    if fact == Fact::Scan {
        host.set_limit(Duration::from_secs(DEADLINE_SECONDS));
    }
    run_on(host, fact, arguments)
}

/// Reads each entry of a checked batch in the check service, as [`super::batch`] does.
pub fn batch(entries: &[BatchEntry], out: &mut dyn Write) -> io::Result<()> {
    let own = RealHost::new();
    batch_on(&CheckHost::new(&own, &ask), entries, out, Instant::now)
}

fn ask(service: Service, words: &[&str], wait: Duration) -> Result<Vec<u8>, String> {
    ask_inner(Path::new(SOCKET_DIR), service, words, wait)
}

/// Asks an inner service within a time: [`ask_inner`].
type Ask<'a> = &'a dyn Fn(Service, &[&str], Duration) -> Result<Vec<u8>, String>;

/// The entries of a closed folder, `None` for one that does not exist, or why they are not known.
type Listing = Rc<Result<Option<Entries>, String>>;

struct CheckHost<'a> {
    /// The machine as this account sees it.
    own: &'a dyn Host,
    ask: Ask<'a>,
    /// The start of the call.
    start: Instant,
    /// How long after the start the inner calls of this fact must be over.
    limit: Cell<Duration>,
    /// The closed folders of this fact, by their ids.
    folders: RefCell<HashMap<&'static str, Listing>>,
    /// The first reason of an inner service for this fact.
    trouble: RefCell<Option<String>>,
}

impl<'a> CheckHost<'a> {
    fn new(own: &'a dyn Host, ask: Ask<'a>) -> Self {
        Self {
            own,
            ask,
            start: own.instant(),
            limit: Cell::new(Duration::from_secs(FACTS_SECONDS)),
            folders: RefCell::new(HashMap::new()),
            trouble: RefCell::new(None),
        }
    }

    fn left(&self) -> Duration {
        let passed = self.own.instant().saturating_duration_since(self.start);
        self.limit.get().saturating_sub(passed)
    }

    /// Asks the service that gives out a closed file or folder. The reason of a failure goes into the
    /// reason of the fact, except the one that some facts go on after.
    fn reader(&self, service: Service, words: &[&str]) -> Result<Vec<u8>, String> {
        let answer = (self.ask)(service, words, self.left().min(READER_WAIT));
        if let Err(why) = &answer
            && why != reader::NOT_REGULAR
        {
            self.note(why);
        }
        answer
    }

    /// Keeps the first reason of an inner service for the reason of the fact.
    fn note(&self, why: &str) {
        let mut trouble = self.trouble.borrow_mut();
        trouble.get_or_insert_with(|| why.to_string());
    }

    /// The result of a program that only a reader may run, `None` for any other program. A program can
    /// take as long as the batch has left, as one that runs here.
    fn program(
        &self,
        program: Program,
        args: &[&str],
    ) -> Option<Result<(Output, Vec<u8>), RunError>> {
        let call = Call::of(program, args)?;
        Some(call.and_then(|call| {
            let answer = (self.ask)(call.service(), &[call.name()], self.left());
            let ran = answer.and_then(|answer| program_reader::unpack(&answer));
            ran.map_err(|why| RunError(io::Error::other(why)))
        }))
    }

    /// The path that a link or a folder behind a link leads to. The reader follows no link, so it is
    /// asked for this one. A path in a closed folder cannot be resolved, but its folder can.
    fn real(&self, path: &Path) -> PathBuf {
        let in_folder = || {
            let folder = self.own.resolve(path.parent()?)?;
            Some(folder.join(path.file_name()?))
        };
        let real = self.own.resolve(path).or_else(in_folder);
        real.unwrap_or_else(|| path.to_path_buf())
    }

    /// The bytes of a file that `denied` says is closed.
    fn closed_file(&self, path: &Path, denied: FsError) -> Result<Vec<u8>, FsError> {
        let path = self.real(path);
        let listed = path
            .to_str()
            .and_then(|p| Some((p, List::with_file(p, self.family())?)));
        let Some((path, service)) = listed else {
            return Err(denied);
        };
        let answer = self.reader(service, &["read", path]).map_err(|why| {
            if why == reader::NOT_REGULAR {
                FsError::NotRegular
            } else {
                other(&why)
            }
        })?;
        match reader::file_of(&answer).map_err(|why| other(&why))? {
            Some(bytes) => Ok(bytes.to_vec()),
            None => Err(FsError::Io(io::ErrorKind::NotFound.into())),
        }
    }

    /// The entries of a folder that `denied` says is closed.
    fn closed_folder(&self, folder: &Path, denied: FsError) -> Result<Listing, FsError> {
        let real = self.real(folder);
        let listed = |folder| List::with_folder(folder, self.family());
        let Some((service, id)) = real.to_str().and_then(listed) else {
            return Err(denied);
        };
        if let Some(known) = self.folders.borrow().get(id) {
            return Ok(known.clone());
        }
        let answer = self.reader(service, &["meta", id]);
        let listing = Rc::new(answer.and_then(|answer| reader::folder_of(&answer)));
        self.folders.borrow_mut().insert(id, listing.clone());
        Ok(listing)
    }

    /// The metadata of an entry of a closed folder.
    fn closed_entry(&self, path: &Path, denied: FsError) -> Result<Option<Meta>, FsError> {
        let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(denied);
        };
        let listing = self.closed_folder(folder, denied)?;
        let entries = listing.as_ref().as_ref().map_err(|why| other(why))?;
        Ok(entries.as_ref().and_then(|e| e.get(name)).copied())
    }

    /// [`closed_entry`](Self::closed_entry) after links. Nothing says where a link in a closed folder
    /// points, so it is an error.
    fn closed_target(&self, path: &Path, denied: FsError) -> Result<Option<Meta>, FsError> {
        let meta = self.closed_entry(path, denied)?;
        if meta.is_some_and(|meta| meta.known_kind().is_none()) {
            return Err(other("it is a link or a device in a closed folder"));
        }
        Ok(meta)
    }

    /// The paths of a closed folder that match a pattern.
    fn closed_matches(&self, pattern: &str, denied: FsError) -> Result<Vec<PathBuf>, FsError> {
        let (folder, last) = pattern.rsplit_once('/').unwrap_or_default();
        let folder = Path::new(folder);
        let listing = self.closed_folder(folder, denied)?;
        let entries = listing.as_ref().as_ref().map_err(|why| other(why))?;
        let names = entries.iter().flat_map(|entries| entries.keys());
        Ok(names
            .filter(|name| fsops::matches_name(OsStr::new(last), name))
            .map(|name| folder.join(name))
            .collect())
    }

    /// Refuses a path in one of the [`CHANGED`] folders, also when a link leads there. With `follow`,
    /// the last name of the path is followed too.
    fn unchanged(&self, path: &Path, follow: bool) -> Result<(), FsError> {
        let real = match (path.parent(), path.file_name()) {
            (Some(folder), Some(name)) if !follow => self.own.resolve(folder).map(|f| f.join(name)),
            _ => self.own.resolve(path),
        };
        let changed = |path: &Path| CHANGED.iter().any(|folder| path.starts_with(folder));
        if changed(path) || real.is_some_and(|real| changed(&real)) {
            return Err(other("systemd changes this folder inside a service"));
        }
        Ok(())
    }
}

fn other(why: &str) -> FsError {
    FsError::Io(io::Error::other(why.to_string()))
}

/// The result of the own look, or that of `ask` when the path is closed to this account.
fn or_ask<T>(
    own: Result<T, FsError>,
    ask: impl FnOnce(FsError) -> Result<T, FsError>,
) -> Result<T, FsError> {
    match own {
        Err(e) if e.is_denied() => ask(e),
        own => own,
    }
}

impl Host for CheckHost<'_> {
    fn family(&self) -> Option<Family> {
        self.own.family()
    }

    fn begin(&self, fact: Fact, arguments: &[&str]) -> Option<Result<String, Cannot>> {
        self.folders.borrow_mut().clear();
        self.trouble.borrow_mut().take();
        self.own.begin(fact, arguments);
        if !needs_root(fact, arguments) {
            return None;
        }
        let words = [&["inspect", fact.name()], arguments].concat();
        let answer = (self.ask)(Service::CheckRoot, &words, self.left());
        Some(match answer.map(String::from_utf8) {
            Ok(Ok(value)) => Ok(value.strip_suffix('\n').unwrap_or(&value).to_string()),
            Ok(Err(_)) => Err(Cannot::new("the value has an unexpected form")),
            Err(why) => {
                let start = format!("cannot read {}: ", fact.name());
                Err(Cannot::new(why.strip_prefix(&start).unwrap_or(&why)))
            }
        })
    }

    fn set_limit(&self, limit: Duration) {
        self.limit.set(limit);
    }

    fn trouble(&self) -> Option<String> {
        self.trouble.borrow().clone().or_else(|| self.own.trouble())
    }

    fn run(&self, program: Program, args: &[&str]) -> Result<Output, RunError> {
        let Some(ran) = self.program(program, args) else {
            return self.own.run(program, args);
        };
        // The callers of this function give a fixed reason, so the one of the service goes with it.
        ran.map(|(output, _)| output)
            .inspect_err(|why| self.note(&why.to_string()))
    }

    fn run_with_stderr(
        &self,
        program: Program,
        args: &[&str],
    ) -> Result<(Output, Vec<u8>), RunError> {
        self.program(program, args)
            .unwrap_or_else(|| self.own.run_with_stderr(program, args))
    }

    fn run_through(
        &self,
        program: Program,
        args: &[&str],
        input: &[u8],
    ) -> Result<Output, RunError> {
        self.own.run_through(program, args, input)
    }

    fn read_config(&self, path: &Path) -> Result<String, FsError> {
        self.unchanged(path, true)?;
        or_ask(self.own.read_config(path), |denied| {
            let bytes = self.closed_file(path, denied)?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        })
    }

    fn read_config_max(&self, path: &Path, max: usize) -> Result<Vec<u8>, FsError> {
        self.unchanged(path, true)?;
        or_ask(self.own.read_config_max(path, max), |denied| {
            let mut bytes = self.closed_file(path, denied)?;
            bytes.truncate(max.saturating_add(1));
            Ok(bytes)
        })
    }

    /// Unlike the shell, a pattern with no match gives no path.
    fn glob(&self, pattern: &str) -> Result<Vec<PathBuf>, FsError> {
        self.glob_existing(pattern, Loops::Skip)
    }

    fn exists_or_link(&self, path: &Path) -> Result<bool, FsError> {
        Ok(self.lstat(path)?.is_some())
    }

    fn lstat(&self, path: &Path) -> Result<Option<Meta>, FsError> {
        self.unchanged(path, false)?;
        or_ask(self.own.lstat(path), |denied| {
            self.closed_entry(path, denied)
        })
    }

    fn glob_existing(&self, pattern: &str, loops: Loops) -> Result<Vec<PathBuf>, FsError> {
        let literal = pattern.find(['*', '?', '[']).map(|meta| &pattern[..meta]);
        let folder = literal.and_then(|start| Some(&start[..=start.rfind('/')?]));
        self.unchanged(Path::new(folder.unwrap_or(pattern)), folder.is_some())?;
        or_ask(self.own.glob_existing(pattern, loops), |denied| {
            self.closed_matches(pattern, denied)
        })
    }

    fn kind(&self, path: &Path) -> Result<Option<Kind>, FsError> {
        self.unchanged(path, true)?;
        or_ask(self.own.kind(path), |denied| {
            let meta = self.closed_target(path, denied)?;
            Ok(meta.and_then(|meta| meta.known_kind()))
        })
    }

    fn is_executable(&self, path: &Path) -> Result<bool, FsError> {
        self.unchanged(path, true)?;
        or_ask(self.own.is_executable(path), |denied| {
            let meta = self.closed_target(path, denied)?;
            let missing = || FsError::Io(io::ErrorKind::NotFound.into());
            Ok(meta.ok_or_else(missing)?.mode & 0o100 != 0)
        })
    }

    fn list_config(&self, dir: &Path) -> Result<Vec<String>, FsError> {
        self.unchanged(dir, true)?;
        or_ask(self.own.list_config(dir), |denied| {
            let listing = self.closed_folder(dir, denied)?;
            match listing.as_ref() {
                Ok(Some(entries)) => Ok(entries
                    .keys()
                    .map(|name| name.to_string_lossy().into_owned())
                    .collect()),
                Ok(None) => Err(FsError::Io(io::ErrorKind::NotFound.into())),
                Err(why) => Err(other(why)),
            }
        })
    }

    fn read_no_follow(&self, path: &Path, sink: &mut dyn FnMut(&[u8])) -> Result<(), FsError> {
        self.own.read_no_follow(path, sink)
    }

    fn stat(&self, path: &Path) -> Result<Option<Meta>, FsError> {
        self.unchanged(path, true)?;
        or_ask(self.own.stat(path), |denied| {
            // A `.` at the end asks for the right to enter the folder. Its metadata does not need it.
            let plain: PathBuf = path.components().collect();
            if plain.as_os_str() != path.as_os_str()
                && let Ok(Some(meta)) = self.own.stat(&plain)
                && meta.known_kind() == Some(Kind::Folder)
            {
                return Ok(Some(meta));
            }
            self.closed_target(path, denied)
        })
    }

    /// The `.` at the end asks for the right to enter the folder, which its own metadata does not need.
    /// A path can be a link into a closed folder, so the question goes on with the target of each link.
    /// A `/` at the end of the path is dropped, because a read of the link would follow it.
    fn in_closed_folder(&self, path: &Path) -> bool {
        let mut path: PathBuf = path.components().collect();
        for _ in 0..=MAX_LINKS {
            let Some(folder) = path.parent() else {
                return false;
            };
            let entered = self.own.stat(&folder.join("."));
            if self.unchanged(&path, true).is_err() || entered.is_err_and(|e| e.is_denied()) {
                return true;
            }
            let Ok(Some(target)) = self.own.read_link(&path) else {
                return false;
            };
            path = folder.join(target).components().collect();
        }
        false
    }

    fn read_link(&self, path: &Path) -> Result<Option<PathBuf>, FsError> {
        self.unchanged(path, false)?;
        self.own.read_link(path)
    }

    fn resolve(&self, path: &Path) -> Option<PathBuf> {
        self.own.resolve(path)
    }

    fn now(&self) -> SystemTime {
        self.own.now()
    }

    fn instant(&self) -> Instant {
        self.own.instant()
    }

    fn pause(&self, time: Duration) {
        self.own.pause(time);
    }

    fn retry_time(&self) -> &Cell<Duration> {
        self.own.retry_time()
    }

    fn approvers_file(&self) -> Result<Vec<u8>, ApproversError> {
        self.own.approvers_file()
    }

    fn list_names(&self, dir: &Path) -> Result<Vec<String>, FsError> {
        self.own.list_names(dir)
    }

    fn has_entry(&self, path: &Path) -> Result<bool, FsError> {
        self.own.has_entry(path)
    }

    fn lock_is_free(&self, path: &Path) -> Result<bool, FsError> {
        self.own.lock_is_free(path)
    }

    fn kernel_release(&self) -> String {
        self.own.kernel_release()
    }
}

#[cfg(test)]
mod tests {
    use protocol::batch;
    use protocol::tables::ROOT_FACTS;
    use rustix::fs::FileType;

    use super::*;
    use crate::inspect::testing::*;

    const FILE: u32 = 0o100_000;
    const LINK: u32 = 0o120_777;

    /// An answer of the reader to `meta`.
    fn entries(entries: &[(&str, u32)]) -> Result<Vec<u8>, String> {
        let entry = |(name, mode): &(&str, u32)| format!("{mode:o} 0 7 {name}\0");
        let text: String = entries.iter().map(entry).collect();
        Ok(format!("found\n{text}").into_bytes())
    }

    fn found(text: &str) -> Result<Vec<u8>, String> {
        Ok(format!("found\n{text}").into_bytes())
    }

    /// Runs `test` with a check service on `own`. `answer` gives the answer to each inner call by its
    /// words. The result is the calls.
    fn serve(
        own: &dyn Host,
        answer: &dyn Fn(&str) -> Result<Vec<u8>, String>,
        test: impl FnOnce(&CheckHost),
    ) -> Vec<String> {
        let calls = RefCell::new(Vec::new());
        let ask = |service: Service, words: &[&str], wait: Duration| {
            let call = format!("{} {}", service.name(), words.join(" "));
            let limit = match service {
                Service::Files => READER_WAIT,
                _ => Duration::from_secs(DEADLINE_SECONDS),
            };
            assert!(wait <= limit, "{call}: {wait:?}");
            calls.borrow_mut().push(call.clone());
            answer(&call)
        };
        test(&CheckHost::new(own, &ask));
        calls.into_inner()
    }

    fn read(host: &CheckHost, fact: Fact, arguments: &str) -> Result<String, String> {
        let words: Vec<&str> = arguments.split_whitespace().collect();
        run_on(host, fact, &words).map_err(|Cannot(why)| why)
    }

    /// The fault: a file that this account may not read counts as missing, or as one of another text.
    #[test]
    fn a_closed_file_is_read_by_the_reader_or_not_at_all() {
        let own = || Fake::new().denied("/etc/login.defs");
        let umask = |answer: Result<Vec<u8>, String>| {
            let mut value = Err(String::new());
            let calls = serve(&own(), &|_| answer.clone(), |host| {
                value = read(host, Fact::ConfigValue, "login_defs UMASK");
            });
            assert_eq!(calls, ["files read /etc/login.defs"]);
            value
        };
        assert_eq!(umask(found("UMASK 027\n")), Ok("027".to_string()));
        assert_eq!(umask(found("")), Ok("unset".to_string()));
        assert_eq!(umask(Ok(b"absent\n".to_vec())), Ok("unset".to_string()));
        let cannot = "a configuration file cannot be read";
        for why in ["cannot reach /x/files.sock: gone", "it is hidden"] {
            assert_eq!(umask(Err(why.to_string())), Err(format!("{cannot}: {why}")));
        }
        let odd = umask(Ok(b"UMASK 027\n".to_vec())).unwrap_err();
        assert!(odd.starts_with(cannot), "{odd}");
        // A closed file that is not on the list, which an include names.
        let own = Fake::new()
            .file("/etc/rsyslog.conf", "$IncludeConfig /etc/other.conf\n")
            .file("/etc/other.conf", "")
            .denied("/etc/other.conf");
        let calls = serve(&own, &|call| panic!("{call}"), |host| {
            let value = read(host, Fact::ConfigValue, "rsyslog input_imtcp");
            assert_eq!(value, Err(cannot.to_string()));
        });
        assert!(calls.is_empty());
        // An open file is read here, and one that is not there is asked from nobody.
        let own = Fake::new().file("/etc/login.defs", "UMASK 022\n");
        serve(&own, &|call| panic!("{call}"), |host| {
            let umask = read(host, Fact::ConfigValue, "login_defs UMASK");
            assert_eq!(umask, Ok("022".to_string()));
            let missing = read(host, Fact::ConfigValue, "useradd_defaults INACTIVE");
            assert_eq!(missing, Ok("unset".to_string()));
        });
    }

    /// The fault: a path behind an automount that is not mounted goes to a reader, or reads as closed, or the
    /// reason of the fact does not name it.
    #[test]
    fn a_path_that_is_not_mounted_is_neither_closed_nor_missing() {
        let root = "1 0 0:1 / / ro - ext4 /dev/vda rw\n";
        let own = || RealHost::with_mounts(&format!("{root}2 1 0:2 / /etc rw - autofs x rw\n"));
        let calls = serve(&own(), &|call| panic!("{call}"), |host| {
            let why = "\"/etc/shells\" is behind an automount that is not mounted";
            let shells = read(host, Fact::Shells, "").unwrap_err();
            assert!(shells.ends_with(&format!(": {why}")), "{shells}");
            // The file of the next fact, so the reason of the first one is gone.
            let umask = read(host, Fact::ConfigValue, "login_defs UMASK").unwrap_err();
            assert!(umask.contains("\"/etc/login.defs\" is behind"), "{umask}");
            for path in ["/etc", "/etc/sudoers.d", "/etc/sudoers.d/a"].map(Path::new) {
                assert!(matches!(host.stat(path), Err(FsError::NotMounted)));
                assert!(!host.in_closed_folder(path), "{path:?}");
            }
            let glob = host.glob("/etc/sudoers.d/*");
            assert!(matches!(glob, Err(FsError::NotMounted)));
        });
        assert!(calls.is_empty());
    }

    /// The fault: the reader is asked for a link, which it refuses. Debian 12 and Ubuntu have the link
    /// `99-sysctl.conf`, and `/lib` is a link where `/usr` is merged.
    #[test]
    fn a_closed_file_behind_a_link_is_read_by_the_reader() {
        let own = Fake::new()
            .folder("/etc/sysctl.d", &["99-sysctl.conf"])
            .denied("/etc/sysctl.d/99-sysctl.conf")
            .link("/etc/sysctl.d/99-sysctl.conf", Ok("/etc/sysctl.conf"))
            .link("/lib", Ok("/usr/lib"))
            .denied("/lib/sysctl.d")
            .denied("/lib/sysctl.d/50-a.conf");
        let answer = |call: &str| match call {
            "files read /etc/sysctl.conf" => found("vm.swappiness = 7\n"),
            "files read /usr/lib/sysctl.d/50-a.conf" => found("vm.swappiness = 5\nvm.a = 1\n"),
            "files meta sysctl_lib" => entries(&[("50-a.conf", FILE | 0o600)]),
            _ => panic!("{call}"),
        };
        serve(&own, &answer, |host| {
            for (key, value) in [("vm.swappiness", "7"), ("vm.a", "1")] {
                assert_eq!(
                    read(host, Fact::SysctlPersisted, key),
                    Ok(value.to_string())
                );
            }
        });
    }

    /// The fault: a closed folder looks empty, or a name in it is lost at the second look.
    #[test]
    fn a_closed_folder_is_described_by_the_reader() {
        let folder = Path::new("/etc/rsyslog.d");
        let at = |name: &str| folder.join(name);
        let mut own = Fake::new().denied("/etc/rsyslog.d");
        for pattern in ["*.conf", "*", "x*"] {
            own.closed.insert(format!("/etc/rsyslog.d/{pattern}"));
        }
        for name in ["a.conf", "b.conf", "dir", "link.conf", "dev", "gone"] {
            let path = format!("/etc/rsyslog.d/{name}");
            own = own
                .unreadable(&path)
                .no_kind(&path)
                .no_mode(&path)
                .stat_error(&path, io::ErrorKind::PermissionDenied);
        }
        let listed = entries(&[
            ("b.conf", FILE | 0o640),
            ("a.conf", FILE | 0o740),
            (".c.conf", FILE | 0o600),
            ("dir", 0o040_750),
            ("link.conf", LINK),
            ("dev", 0o020_666),
        ]);
        let calls = serve(&own, &|_| listed.clone(), |host| {
            let names = [".c.conf", "a.conf", "b.conf", "dev", "dir", "link.conf"];
            assert_eq!(host.list_config(folder).unwrap(), names);
            let paths = |names: &[&str]| -> Vec<PathBuf> { names.iter().map(|n| at(n)).collect() };
            for (pattern, names) in [
                ("*.conf", &["a.conf", "b.conf", "link.conf"][..]),
                ("*", &names[1..]),
                ("x*", &[]),
            ] {
                let pattern = format!("/etc/rsyslog.d/{pattern}");
                let matches = host.glob_existing(&pattern, Loops::Skip).unwrap();
                assert_eq!(matches, paths(names), "{pattern}");
                assert_eq!(host.glob(&pattern).unwrap(), paths(names), "{pattern}");
            }
            let meta = |kind, mode| Meta {
                kind,
                mode,
                uid: 0,
                gid: 7,
            };
            let b = Some(meta(FileType::RegularFile, 0o640));
            assert_eq!(host.lstat(&at("b.conf")).unwrap(), b);
            assert_eq!(host.stat(&at("b.conf")).unwrap(), b);
            let link = host.lstat(&at("link.conf")).unwrap().unwrap();
            assert_eq!(link.kind, FileType::Symlink);
            assert_eq!(host.kind(&at("b.conf")).unwrap(), Some(Kind::File));
            assert_eq!(host.kind(&at("dir")).unwrap(), Some(Kind::Folder));
            assert!(host.is_executable(&at("a.conf")).unwrap());
            assert!(!host.is_executable(&at("b.conf")).unwrap());
            for name in ["link.conf", "dev"] {
                assert!(host.kind(&at(name)).is_err(), "{name}");
                assert!(host.stat(&at(name)).is_err(), "{name}");
                assert!(host.is_executable(&at(name)).is_err(), "{name}");
            }
            assert_eq!(host.lstat(&at("gone")).unwrap(), None);
            assert_eq!(host.kind(&at("gone")).unwrap(), None);
            assert!(!host.exists_or_link(&at("gone")).unwrap());
        });
        // One answer serves the whole fact, and the next fact asks again.
        assert_eq!(calls, ["files meta rsyslog_d"]);
        let calls = serve(&own, &|_| listed.clone(), |host| {
            for _ in 0..2 {
                assert!(host.begin(Fact::ConfigValue, &[]).is_none());
                host.list_config(folder).unwrap();
            }
        });
        assert_eq!(calls.len(), 2);
        // No answer, and a folder that is not there.
        serve(&own, &|_| Err("gone".to_string()), |host| {
            assert!(host.list_config(folder).is_err());
            assert!(host.glob("/etc/rsyslog.d/*").is_err());
            assert!(host.lstat(&at("a.conf")).is_err());
            assert_eq!(host.trouble(), Some("gone".to_string()));
        });
        serve(&own, &|_| Ok(b"absent\n".to_vec()), |host| {
            assert!(host.list_config(folder).unwrap_err().is_missing());
            assert!(host.glob("/etc/rsyslog.d/*").unwrap().is_empty());
        });
    }

    #[test]
    fn a_closed_folder_without_an_id_is_an_error() {
        let mut own = Fake::new()
            .denied("/etc/other")
            .unreadable("/etc/other/a")
            .no_kind("/etc/other/a");
        own.closed.insert("/etc/other/*".to_string());
        let calls = serve(&own, &|call| panic!("{call}"), |host| {
            let (folder, file) = (Path::new("/etc/other"), Path::new("/etc/other/a"));
            assert!(host.list_config(folder).unwrap_err().is_denied());
            assert!(host.glob("/etc/other/*").is_err());
            assert!(host.glob_existing("/etc/other/*", Loops::Skip).is_err());
            assert!(host.lstat(file).is_err() && host.kind(file).is_err());
            assert!(host.exists_or_link(file).is_err());
        });
        assert!(calls.is_empty());
    }

    /// The fault: a fact shows what the unit of the service has in a folder, and not the target.
    #[test]
    fn a_folder_that_systemd_changes_is_never_looked_at() {
        let own = Fake::new()
            .directory("/run/credentials", 0, 0, 0)
            .directory("/home/a", 0, 0, 0)
            .link("/home/a", Ok("/run/credentials/a"))
            .link("/r", Ok("/run/systemd"));
        serve(&own, &|call| panic!("{call}"), |host| {
            for path in [
                "/run/credentials",
                "/run/systemd/incoming/x",
                "/home/a",
                "/r/incoming",
            ] {
                let path = Path::new(path);
                assert!(host.stat(path).is_err(), "{path:?}");
                assert!(host.kind(path).is_err(), "{path:?}");
                assert!(host.list_config(path).is_err(), "{path:?}");
                assert!(host.read_config(path).is_err(), "{path:?}");
            }
            assert!(host.glob_existing("/r/incoming/*", Loops::Skip).is_err());
            assert!(host.lstat(Path::new("/r/incoming")).is_err());
            // The link itself is not in the folder.
            assert!(host.lstat(Path::new("/home/a")).is_ok());
            assert!(host.stat(Path::new("/run/systemd")).is_ok());
        });
    }

    /// The fault: a fact that needs root is read here, where it can give a wrong value.
    #[test]
    fn the_facts_of_root_come_from_the_root_service() {
        // The folder of a volatile journal, which no other service can list.
        let mut own = Fake::new();
        own.closed.insert("/run/log/journal/*/*".to_string());
        // What the plain read of a closed approvers file gives.
        own.approvers = Err(ApproversError::NotRegular);
        let answer = |call: &str| match call {
            "check-root inspect sysctl a.b" => Ok(b"1\n".to_vec()),
            "check-root inspect nonce p1" => Ok(b"a b\nc\n".to_vec()),
            "check-root inspect pending" => Err("cannot read pending: gone".to_string()),
            "check-root inspect glob_meta journal_files" => Ok(b"absent\n".to_vec()),
            "check-root inspect approver_keys" => Ok(b"none\n".to_vec()),
            _ => Err("cannot reach /x/check-root.sock: gone".to_string()),
        };
        serve(&own, &answer, |host| {
            assert_eq!(read(host, Fact::Sysctl, "a.b"), Ok("1".into()));
            assert!(read(host, Fact::Nonce, "p1").is_err());
            assert_eq!(read(host, Fact::Pending, ""), Err("gone".to_string()));
            assert_eq!(read(host, Fact::ApproverKeys, ""), Ok("none".to_string()));
            for fact in ROOT_FACTS {
                assert!(read(host, fact, "x").is_err());
            }
            let files = read(host, Fact::GlobMeta, "journal_files");
            assert_eq!(files, Ok("absent".to_string()));
        });
        assert!(own.ran.borrow().is_empty() && own.read.borrow().is_empty());
    }

    /// The fault: the account of a healthy home folder in a closed folder is a finding, or an error that
    /// has another cause is none.
    #[test]
    fn a_home_in_a_closed_folder_is_closed() {
        let denied = io::ErrorKind::PermissionDenied;
        let own = clean_machine("debian-13")
            .stat_error("/srv/private", denied)
            .stat_error("/srv/private/a", denied)
            .stat_error("/srv/b", denied)
            .directory("/srv", 0o755, 0, 0)
            // A home that is a link to a link into the closed folder, and one that is a loop.
            .stat_error("/srv/open/d", denied)
            .link("/srv/open/d", Ok("next"))
            .link("/srv/open/next", Ok("/srv/private/d"))
            .stat_error("/srv/e", denied)
            .link("/srv/e", Ok("/srv/e"))
            .directory("/srv/ops", 0o700, 7, 0)
            .file(
                "/etc/passwd",
                "a:x:7:0::/srv/private/a:/s\nb:x:7:0::/srv/b:/s\nc:x:7:0::/run/credentials/c:/s\n\
                 d:x:7:0::/srv/open/d/:/s\ne:x:7:0::/srv/e:/s\nf:x:7:0::/srv/ops/./:/s\n",
            );
        serve(&own, &|call| panic!("{call}"), |host| {
            let value = read(host, Fact::Accounts, "").unwrap();
            let homes: Vec<&str> = value
                .lines()
                .map(|line| line.split(' ').nth(12).unwrap())
                .collect();
            assert_eq!(
                homes,
                [
                    "closed",
                    "unreadable",
                    "closed",
                    "closed",
                    "unreadable",
                    "0700"
                ]
            );
        });
        // The metadata of a closed folder itself is open.
        let asked = |path: &str| own.stated.borrow().iter().any(|p| p.as_os_str() == path);
        assert!(asked("/srv/private/.") && asked("/srv/."));
    }

    /// An answer of a reader to `sshd -T` or to `nft`.
    fn ran(line: &str, bytes: &str) -> Result<Vec<u8>, String> {
        Ok(format!("{line}\n{bytes}").into_bytes())
    }

    /// The fault: each fact of a batch has the whole time for its new tries again.
    #[test]
    fn the_facts_of_a_batch_share_the_time_for_new_tries() {
        let own = Fake::new();
        let calls = Cell::new(0);
        // The firewall reader on a machine whose listing takes 4 seconds and fails.
        let ask = |service: Service, words: &[&str], _: Duration| {
            assert_eq!((service, words), (Service::ReadFirewall, &["text"][..]));
            own.clock.set(own.clock.get() + Duration::from_secs(4));
            calls.set(calls.get() + 1);
            ran("1 0 0", "")
        };
        let host = CheckHost::new(&own, &ask);
        for tries in [2, 1, 1] {
            let before = calls.get();
            assert!(read(&host, Fact::FirewallInput, "").is_err());
            assert_eq!(calls.get() - before, tries);
        }
    }

    /// The fault: a JSON listing that hangs gives a value, and no error says that the time is over.
    #[test]
    fn a_json_that_uses_up_the_time_is_an_error() {
        let own = Fake::new();
        let text = "table ip a {\n\tset b {\n\t\ttype ipv4_addr\n\t}\n}\n";
        let ask = |_: Service, words: &[&str], wait: Duration| {
            if words == ["json"] {
                own.clock.set(own.clock.get() + wait);
            }
            if words == ["json"] || wait.is_zero() {
                return Err("no time is left".to_string());
            }
            ran(&format!("0 0 {}", text.len()), text)
        };
        let host = CheckHost::new(&own, &ask);
        let refused = read(&host, Fact::FirewallInput, "").unwrap_err();
        assert!(refused.contains("no time is left"), "{refused}");
    }

    /// The fault: `sshd -T` or `nft` runs in the check service, where `nft` of Ubuntu 20.04 finds no rules
    /// and no error, or an answer that never came reads as no rules.
    #[test]
    fn a_program_of_a_reader_is_never_run_here() {
        let config = "port 22\nhostkey /etc/ssh/a\npermitrootlogin no\n";
        let json = "{\"nftables\": []}";
        let mut own = Fake::new()
            .program(
                "ss -Hlntu --cgroup",
                0,
                "udp UNCONN 0 0 0.0.0.0:9 0.0.0.0:*\n",
            )
            .program("ss -Hltn", 0, "LISTEN 0 1 0.0.0.0:22 0.0.0.0:*\n");
        own.tables = Ok(vec!["seawall-p1.nft".to_string()]);
        let facts = [
            (Fact::SshdOption, "permitrootlogin", "no"),
            (Fact::SshdHostKeys, "", "absent"),
            (Fact::FirewallInput, "", "none accept no no"),
            (Fact::SeawallTables, "", "seawall-p1 missing"),
            (Fact::Listening, "22", "non-local firewall=allowed"),
            (Fact::ListeningPorts, "", "udp 9 non-local - no"),
        ];
        let answer = |call: &str| match call {
            "read-ssh effective" => ran(&format!("0 0 {}", config.len()), config),
            "read-firewall text" => ran("0 0 0", ""),
            "read-firewall json" => ran(&format!("0 0 {}", json.len()), json),
            _ => panic!("{call}"),
        };
        serve(&own, &answer, |host| {
            for (fact, word, want) in facts {
                assert_eq!(read(host, fact, word), Ok(want.to_string()), "{fact:?}");
            }
            // No reader has such a call.
            for args in [&["-t"][..], &["-T", "-f", "/a"]] {
                assert!(host.run(Program::Sshd, args).is_err());
            }
            assert!(
                host.run_with_stderr(Program::Nft, &["flush", "ruleset"])
                    .is_err()
            );
        });
        // The reader is gone, has no right, or gives a cut result.
        let gone = "cannot reach /x/r.sock: gone";
        let missing = "sandbox_missing: CapInh";
        for (answer, why) in [
            (Err(gone.to_string()), gone),
            (Err(missing.to_string()), missing),
            (ran("0 0 9", ""), "the reader gave an unexpected answer"),
        ] {
            serve(&own, &|_| answer.clone(), |host| {
                for (fact, word, _) in facts {
                    let refused = read(host, fact, word).unwrap_err();
                    assert!(refused.contains(why), "{fact:?}: {refused}");
                }
            });
        }
        let ran = own.ran.borrow();
        assert!(ran.iter().all(|call| call.starts_with("ss ")), "{ran:?}");
    }

    /// The fault: a drop-in of sshd of mode 0600, as some cloud images have one, makes the facts of the SSH
    /// server unreadable, or its text is left out.
    #[test]
    fn a_closed_drop_in_of_sshd_comes_from_the_ssh_reader() {
        let config = "/etc/ssh/sshd_config";
        let mut own = Fake::new()
            .file(config, "Include /etc/ssh/sshd_config.d/*.conf\n")
            .denied("/etc/ssh/sshd_config.d/a.conf");
        own.closed
            .insert("/etc/ssh/sshd_config.d/*.conf".to_string());
        let answer = |call: &str| match call {
            "read-ssh meta sshd_dropins" => entries(&[("a.conf", FILE | 0o600)]),
            "read-ssh read /etc/ssh/sshd_config.d/a.conf" => found("Match User x\nBanner none\n"),
            _ => panic!("{call}"),
        };
        serve(&own, &answer, |host| {
            let keywords = read(host, Fact::SshdMatchKeywords, "");
            assert_eq!(keywords, Ok("banner".to_string()));
        });
    }

    /// The fault: an inner call waits longer than the time that the batch has left.
    #[test]
    fn an_inner_call_ends_with_the_time_of_the_batch() {
        let own = Fake::new()
            .denied("/etc/login.defs")
            .denied("/etc/ssh/sshd_config");
        let waits = RefCell::new(Vec::new());
        let ask = |_: Service, _: &[&str], wait: Duration| {
            waits.borrow_mut().push(wait.as_secs());
            Err("late".to_string())
        };
        let host = CheckHost::new(&own, &ask);
        for passed in [0, 115, 120] {
            own.clock.set(Duration::from_secs(passed));
            assert!(read(&host, Fact::Pending, "").is_err());
            for (fact, word) in [
                (Fact::ConfigValue, "login_defs UMASK"),
                (Fact::SshdMatchKeywords, ""),
                (Fact::SshdOption, "port"),
                (Fact::FirewallInput, ""),
            ] {
                assert!(read(&host, fact, word).is_err());
            }
        }
        let all = FACTS_SECONDS;
        assert_eq!(
            *waits.borrow(),
            [[all, 10, 10, all, all], [5; 5], [0; 5]].concat()
        );
        // A single `scan` has more time.
        own.clock.set(Duration::ZERO);
        assert!(run_single(&host, Fact::Scan, &["/srv"]).is_err());
        assert_eq!(waits.borrow().last(), Some(&DEADLINE_SECONDS));
    }

    /// The fault: a fact that hangs before a scan takes the time of the scan, and every check of a scan
    /// is without a result. The inner service here uses all the time that it gets.
    #[test]
    fn a_fact_that_hangs_leaves_the_scan_its_time() {
        const RULES: &str = "text";
        let all = DEADLINE_SECONDS;
        let firewall = || entry(Fact::FirewallInput, None);
        let scan = || entry(Fact::Scan, Some("/srv"));
        for (entries, waited, statuses) in [
            // The scan can take 240 seconds, and the second fact did not start.
            (
                vec![firewall(), firewall(), scan()],
                vec![(RULES, 120), ("inspect scan /srv", 280)],
                "1 skipped 1",
            ),
            // A fact after the last scan has all the time of the batch.
            (
                vec![scan(), firewall()],
                vec![("inspect scan /srv", all)],
                "1 skipped",
            ),
            // Without a scan, nobody waits longer.
            (
                vec![firewall(), firewall()],
                vec![(RULES, 120)],
                "1 skipped",
            ),
        ] {
            let own = Fake::new();
            let waits = RefCell::new(Vec::new());
            let ask = |_: Service, words: &[&str], wait: Duration| {
                waits.borrow_mut().push((words.join(" "), wait.as_secs()));
                own.clock.set(own.clock.get() + wait);
                Err("late".to_string())
            };
            let mut out = Vec::new();
            let host = CheckHost::new(&own, &ask);
            batch_on(&host, &entries, &mut out, || own.instant()).unwrap();
            let got = batch::parse_output(&out).unwrap();
            let got: Vec<&str> = got.iter().map(|entry| entry.status.word()).collect();
            assert_eq!(got.join(" "), statuses);
            let waited = waited.iter().map(|(call, s)| (call.to_string(), *s));
            assert_eq!(*waits.borrow(), waited.collect::<Vec<_>>());
        }
    }
}
