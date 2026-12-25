//! The host of the check service, which has no right that another account does not have.
//!
//! It looks as its own account first, so links and open files work as everywhere else. Only after
//! "permission denied" does it ask the file reader, for a path of the reader's closed list. For any
//! other closed path, the fact cannot be read. A closed file never looks like one that is missing, and a
//! closed folder never looks like an empty one.
//!
//! The entries of a closed folder come from one answer of the reader, which the host keeps for one
//! fact. The second look at an entry, such as the one for its mode, reads the same answer.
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

use protocol::batch::DEADLINE_SECONDS;
use protocol::facts::Fact;
use protocol::parse::approvers::ApproversError;
use protocol::tables::{Program, meta_id, needs_root, reader_gives};

use super::{Cannot, Host, RealHost, batch_on, run_on};
use crate::BatchEntry;
use crate::fsops::{self, FsError, Kind, Loops, Meta};
use crate::reader::{self, Entries};
use crate::run::{Output, RunError};
use crate::tries::RETRY_TIME;
use crate::way_in::{self, SOCKET_DIR, Service, ask_inner};

/// The most time for one answer of the file reader.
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
    run_on(&CheckHost::new(&own, &ask), fact, arguments)
}

/// Reads each entry of a checked batch in the check service, as [`super::batch`] does.
pub fn batch(entries: &[BatchEntry], out: &mut dyn Write) -> io::Result<()> {
    let own = RealHost::new();
    batch_on(&CheckHost::new(&own, &ask), entries, out, Instant::now)
}

/// Reads the fact in the root service, for one call of the check service. `input` is what the check
/// service has left for the new tries of [`super::ruleset`], and the second value is what is left after
/// the read. Every call is a process of its own, so without this each one has the whole time again.
pub fn run_as_root<T: AsRef<str>>(
    fact: Fact,
    arguments: &[T],
    input: &[u8],
) -> (Result<String, Cannot>, Duration) {
    let host = RealHost::new();
    host.retry_time.set(retry_time_of(input));
    let value = run_on(&host, fact, arguments);
    (value, host.retry_time.get())
}

/// The time in a request, never more than one call of the helper has. An input that is no time gives
/// none, and then the first try is the only one.
fn retry_time_of(input: &[u8]) -> Duration {
    way_in::millis_of(input).map_or(Duration::ZERO, |left| left.min(RETRY_TIME))
}

fn ask(
    service: Service,
    words: &[&str],
    wait: Duration,
    retry_time: &Cell<Duration>,
) -> Result<Vec<u8>, String> {
    ask_inner(Path::new(SOCKET_DIR), service, words, wait, retry_time)
}

/// Asks an inner service within a time, and takes from the cell what the service used of it:
/// [`ask_inner`].
type Ask<'a> = &'a dyn Fn(Service, &[&str], Duration, &Cell<Duration>) -> Result<Vec<u8>, String>;

/// The entries of a closed folder, `None` for one that does not exist, or why they are not known.
type Listing = Rc<Result<Option<Entries>, String>>;

struct CheckHost<'a> {
    /// The machine as this account sees it.
    own: &'a dyn Host,
    ask: Ask<'a>,
    /// When the last inner call must be over.
    end: Instant,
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
            end: own.instant() + Duration::from_secs(DEADLINE_SECONDS),
            folders: RefCell::new(HashMap::new()),
            trouble: RefCell::new(None),
        }
    }

    fn left(&self) -> Duration {
        self.end.saturating_duration_since(self.own.instant())
    }

    /// Asks the file reader. The reason of a failure goes into the reason of the fact, except the one
    /// that some facts go on after.
    fn reader(&self, words: &[&str]) -> Result<Vec<u8>, String> {
        let answer = (self.ask)(
            Service::Files,
            words,
            self.left().min(READER_WAIT),
            self.retry_time(),
        );
        if let Err(why) = &answer
            && why != reader::NOT_REGULAR
        {
            let mut trouble = self.trouble.borrow_mut();
            trouble.get_or_insert_with(|| why.clone());
        }
        answer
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
        let Some(path) = path.to_str().filter(|path| reader_gives(path)) else {
            return Err(denied);
        };
        let answer = self.reader(&["read", path]).map_err(|why| {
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
        let Some(id) = self.real(folder).to_str().and_then(meta_id) else {
            return Err(denied);
        };
        if let Some(known) = self.folders.borrow().get(id) {
            return Ok(known.clone());
        }
        let answer = self.reader(&["meta", id]);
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
    fn begin(&self, fact: Fact, arguments: &[&str]) -> Option<Result<String, Cannot>> {
        self.folders.borrow_mut().clear();
        self.trouble.borrow_mut().take();
        if !needs_root(fact, arguments) {
            return None;
        }
        let words = [&["inspect", fact.name()], arguments].concat();
        let answer = (self.ask)(Service::CheckRoot, &words, self.left(), self.retry_time());
        Some(match answer.map(String::from_utf8) {
            Ok(Ok(value)) => Ok(value.strip_suffix('\n').unwrap_or(&value).to_string()),
            Ok(Err(_)) => Err(Cannot::new("the value has an unexpected form")),
            Err(why) => {
                let start = format!("cannot read {}: ", fact.name());
                Err(Cannot::new(why.strip_prefix(&start).unwrap_or(&why)))
            }
        })
    }

    fn trouble(&self) -> Option<String> {
        self.trouble.borrow().clone()
    }

    fn run(&self, program: Program, args: &[&str]) -> Result<Output, RunError> {
        self.own.run(program, args)
    }

    fn run_with_stderr(
        &self,
        program: Program,
        args: &[&str],
    ) -> Result<(Output, Vec<u8>), RunError> {
        self.own.run_with_stderr(program, args)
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

    fn cgroup(&self, pid: u32) -> Result<String, FsError> {
        self.own.cgroup(pid)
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
        own: &Fake,
        answer: &dyn Fn(&str) -> Result<Vec<u8>, String>,
        test: impl FnOnce(&CheckHost),
    ) -> Vec<String> {
        let calls = RefCell::new(Vec::new());
        let ask = |service: Service, words: &[&str], wait: Duration, _: &Cell<Duration>| {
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
            "check-root inspect listening 22" => Ok(b"local-only\n".to_vec()),
            "check-root inspect nonce p1" => Ok(b"a b\nc\n".to_vec()),
            "check-root inspect pending" => Err("cannot read pending: gone".to_string()),
            "check-root inspect glob_meta journal_files" => Ok(b"absent\n".to_vec()),
            "check-root inspect approver_keys" => Ok(b"none\n".to_vec()),
            _ => Err("cannot reach /x/check-root.sock: gone".to_string()),
        };
        serve(&own, &answer, |host| {
            assert_eq!(read(host, Fact::Listening, "22"), Ok("local-only".into()));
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

    /// The fault: each fact of the root service has the whole time for its new tries again.
    #[test]
    fn the_facts_of_a_batch_share_the_time_for_new_tries() {
        let own = Fake::new();
        let tries = RefCell::new(Vec::new());
        // The root service on a machine whose listing takes 4 seconds and fails.
        let ask = |_: Service, _: &[&str], _: Duration, left: &Cell<Duration>| {
            let mut root = Fake::new().program(RULESET, 1, "");
            root.run_time = Duration::from_secs(4);
            root.retry_time
                .set(retry_time_of(&way_in::millis(left.get())));
            let answer = root.read(Fact::FirewallInput, None);
            left.set(root.retry_time.get());
            tries.borrow_mut().push(root.ran.borrow().len());
            answer.map(String::into_bytes)
        };
        let host = CheckHost::new(&own, &ask);
        for _ in 0..3 {
            assert!(read(&host, Fact::FirewallInput, "").is_err());
        }
        assert_eq!(*tries.borrow(), [2, 1, 1]);
        assert_eq!(retry_time_of(b"4000"), Duration::from_secs(4));
        assert_eq!(retry_time_of(b"3600000"), RETRY_TIME);
        for odd in [&b""[..], b"-1", b"x"] {
            assert_eq!(retry_time_of(odd), Duration::ZERO);
        }
    }

    /// The fault: an inner call waits longer than the time that the batch has left.
    #[test]
    fn an_inner_call_ends_with_the_time_of_the_batch() {
        let own = Fake::new().denied("/etc/login.defs");
        let waits = RefCell::new(Vec::new());
        let ask = |_: Service, _: &[&str], wait: Duration, _: &Cell<Duration>| {
            waits.borrow_mut().push(wait.as_secs());
            Err("late".to_string())
        };
        let host = CheckHost::new(&own, &ask);
        for passed in [0, 275, 400] {
            own.clock.set(Duration::from_secs(passed));
            assert!(read(&host, Fact::Pending, "").is_err());
            assert!(read(&host, Fact::ConfigValue, "login_defs UMASK").is_err());
        }
        assert_eq!(*waits.borrow(), [DEADLINE_SECONDS, 10, 5, 5, 0, 0]);
    }
}
