//! `inspect`: reads one of the helper's 10 facts, or each fact of a batch ([`batch_on`]). The first 7 read as `run_fact` and the `fact_*`
//! functions of `helper/seawall-helper` read them, and `approver_keys` reads the approvers file
//! with the file checks of a signed `apply` ([`crate::signature`]). `sshd_option` runs `sshd -T`,
//! and `sshd_match_keywords` reads `sshd_config` and its `Include` files. The programs run through [`crate::run`] and the files are read
//! through [`crate::fsops`], behind the [`Host`] trait, so the unit tests drive every branch with
//! a fake host. The parsers of `protocol::parse` turn the outputs into the values.

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use protocol::args::valid_plan_id;
use protocol::batch::{self, DEADLINE_SECONDS, EntryStatus, UNKNOWN_FACT};
use protocol::facts::Fact;
use protocol::parse::approvers::{self, ApproversError};
use protocol::parse::{ParseError, dpkg_status, nft, os_release, passwd_shadow, ss, sshd};
use protocol::tables::Program;
use sha2::{Digest, Sha256};

use crate::fsops::{self, FsError};
use crate::run::{self, Output, RunError};
use crate::signature::{self, APPROVERS_FILE, SIGNED_DIR};
use crate::{BatchEntry, PREFIX};

/// The path of the installed helper, which `helper_checksum` hashes.
pub const HELPER_PATH: &str = "/usr/local/sbin/seawall-helper";
/// The folder of the saved states, whose plan folders `pending` lists.
pub const STATE_DIR: &str = "/var/lib/seawall-target";
/// The main sshd configuration file.
pub const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";
/// The file that `os_release` reads.
pub const OS_RELEASE: &str = "/etc/os-release";

/// The fact cannot be read: exit 1 with the line `seawall-helper: cannot read <fact>: <reason>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cannot(pub String);

impl Cannot {
    fn new(reason: &str) -> Self {
        Self(reason.to_string())
    }
}

impl From<ParseError> for Cannot {
    fn from(e: ParseError) -> Self {
        Self::new(e.0)
    }
}

/// What a fact needs from the machine.
pub trait Host {
    /// Runs a program: [`run::run`].
    fn run(&self, program: Program, args: &[&str]) -> Result<Output, RunError>;
    /// The text of a configuration file: [`fsops::read_config`].
    fn read_config(&self, path: &Path) -> Result<String, FsError>;
    /// The pathname expansion of an `Include` pattern: [`fsops::glob`].
    fn glob(&self, pattern: &str) -> Vec<PathBuf>;
    /// `[ -e ] || [ -L ]`: [`fsops::exists_or_link`].
    fn exists_or_link(&self, path: &Path) -> bool;
    /// Opens a regular file with no link on its path ([`fsops::open_no_follow`]) and hands its
    /// bytes to `sink` in pieces, to the end.
    fn read_no_follow(&self, path: &Path, sink: &mut dyn FnMut(&[u8])) -> Result<(), FsError>;
    /// The plan folders of `pending`: [`fsops::plan_dirs`].
    fn plan_dirs(&self, dir: &Path) -> Result<Vec<String>, FsError>;
    /// The clock.
    fn now(&self) -> SystemTime;
    /// The approvers file after its file checks: [`signature::read_approvers`].
    fn approvers_file(&self) -> Result<Vec<u8>, ApproversError>;
}

/// The machine the helper runs on.
pub struct RealHost;

impl Host for RealHost {
    fn run(&self, program: Program, args: &[&str]) -> Result<Output, RunError> {
        run::run(program, args)
    }

    fn read_config(&self, path: &Path) -> Result<String, FsError> {
        fsops::read_config(path)
    }

    fn glob(&self, pattern: &str) -> Vec<PathBuf> {
        fsops::glob(pattern)
    }

    fn exists_or_link(&self, path: &Path) -> bool {
        fsops::exists_or_link(path)
    }

    fn read_no_follow(&self, path: &Path, sink: &mut dyn FnMut(&[u8])) -> Result<(), FsError> {
        let mut file = std::fs::File::from(fsops::open_no_follow(path)?);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match file.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => sink(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn plan_dirs(&self, dir: &Path) -> Result<Vec<String>, FsError> {
        fsops::plan_dirs(dir)
    }

    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn approvers_file(&self) -> Result<Vec<u8>, ApproversError> {
        signature::read_approvers(Path::new(APPROVERS_FILE), 0)
    }
}

/// Reads the fact on this machine. The argument is the one that [`crate::parse_args`] checked.
pub fn run(fact: Fact, argument: Option<&str>) -> Result<String, Cannot> {
    run_on(&RealHost, fact, argument)
}

/// Reads the fact through `host`. The value must have the fact's form and fit its output limit
/// with its newline, else the fact cannot be read.
pub fn run_on(host: &dyn Host, fact: Fact, argument: Option<&str>) -> Result<String, Cannot> {
    let arg = argument.unwrap_or("");
    let value = match fact {
        Fact::SshPasswordLogin => ssh_password_login(host)?,
        Fact::AccountState => account_state(host, arg)?,
        Fact::Listening => listening(host, arg)?,
        Fact::PackageVersion => package_version(host, arg)?,
        Fact::HelperChecksum => helper_checksum(host)?,
        Fact::Pending => pending(host)?,
        Fact::OsRelease => os_release(host)?,
        Fact::ApproverKeys => approver_keys(host),
        Fact::SshdOption => sshd_option(host, arg)?,
        Fact::SshdMatchKeywords => sshd_match_keywords(host)?,
    };
    if !fact.can_print(&value) || value.len() + 1 > fact.max_output() {
        return Err(Cannot::new("the value has an unexpected form"));
    }
    Ok(value)
}

/// Reads each entry of a checked batch on this machine and writes it to `out`, with the real
/// clock.
pub fn batch(entries: &[BatchEntry], out: &mut dyn Write) -> io::Result<()> {
    batch_on(&RealHost, entries, out, Instant::now)
}

/// Reads each entry of a checked batch through `host`, in order, and writes each to `out` as
/// soon as it is read: the header line `#seawall <index> <status> <length>`, then the bytes and
/// a line feed. The bytes are the value of a single `inspect` for status 0, and its stderr line
/// for status 1 and for an unknown fact, status 64. All without their line feed. The deadline
/// is [`DEADLINE_SECONDS`] after the first reading of `now`. An entry not started by then is
/// `skipped`, whatever its fact. An entry that has started runs to its end. A failed write
/// stops the batch.
pub fn batch_on(
    host: &dyn Host,
    entries: &[BatchEntry],
    out: &mut dyn Write,
    mut now: impl FnMut() -> Instant,
) -> io::Result<()> {
    let deadline = now().checked_add(Duration::from_secs(DEADLINE_SECONDS));
    for (i, entry) in entries.iter().enumerate() {
        let (status, bytes) = if deadline.is_some_and(|d| now() >= d) {
            (EntryStatus::Skipped, String::new())
        } else {
            match entry {
                BatchEntry::Unknown => (EntryStatus::Refused, format!("{PREFIX}{UNKNOWN_FACT}")),
                BatchEntry::Fact { fact, argument } => {
                    match run_on(host, *fact, argument.as_deref()) {
                        Ok(value) => (EntryStatus::Ok, value),
                        Err(Cannot(reason)) => (
                            EntryStatus::Cannot,
                            format!("{PREFIX}cannot read {}: {reason}", fact.name()),
                        ),
                    }
                }
            }
        };
        out.write_all(batch::header(i + 1, status, bytes.len()).as_bytes())?;
        out.write_all(bytes.as_bytes())?;
        out.write_all(b"\n")?;
    }
    Ok(())
}

/// Runs a program and keeps its output when it exited 0, else gives `reason`.
fn run_ok(
    host: &dyn Host,
    program: Program,
    args: &[&str],
    reason: &str,
) -> Result<String, Cannot> {
    match host.run(program, args) {
        Ok(out) if out.success() => Ok(out.stdout),
        _ => Err(Cannot::new(reason)),
    }
}

/// The exit code of a program that started and exited, else `None`.
fn exit_code(host: &dyn Host, program: Program, args: &[&str]) -> (Option<i32>, String) {
    match host.run(program, args) {
        Ok(out) => (out.code, out.stdout),
        Err(_) => (None, String::new()),
    }
}

const SSHD_FILE: &str = "an sshd configuration file cannot be read";

/// The output of `sshd -T`: the effective configuration of the SSH server.
fn sshd_t(host: &dyn Host) -> Result<String, Cannot> {
    run_ok(host, Program::Sshd, &["-T"], "sshd -T failed")
}

/// The text of the main sshd configuration file.
fn sshd_config(host: &dyn Host) -> Result<String, Cannot> {
    host.read_config(Path::new(SSHD_CONFIG))
        .map_err(|_| Cannot::new(SSHD_FILE))
}

/// The texts of the files that an `Include` pattern matches. A path that does not exist, such as a
/// pattern with no file, is left out.
fn sshd_include(host: &dyn Host, pattern: &str) -> Result<Vec<String>, ParseError> {
    host.glob(pattern)
        .iter()
        .filter(|path| host.exists_or_link(path))
        .map(|path| host.read_config(path).map_err(|_| ParseError(SSHD_FILE)))
        .collect()
}

fn ssh_password_login(host: &dyn Host) -> Result<String, Cannot> {
    let out = sshd_t(host)?;
    let global = sshd::effective(&out)?;
    // The shell's early returns for "yes *" and "no yes yes": no file is read.
    if global.password || (global.kbd_interactive && global.use_pam) {
        return Ok("enabled".to_string());
    }
    let flags = sshd::match_flags(&sshd_config(host)?, |pattern| sshd_include(host, pattern))?;
    Ok(sshd::password_login(global, flags).to_string())
}

fn sshd_option(host: &dyn Host, keyword: &str) -> Result<String, Cannot> {
    Ok(sshd::option(&sshd_t(host)?, keyword)?)
}

fn sshd_match_keywords(host: &dyn Host) -> Result<String, Cannot> {
    Ok(sshd::match_keywords(&sshd_config(host)?, |pattern| {
        sshd_include(host, pattern)
    })?)
}

fn account_state(host: &dyn Host, name: &str) -> Result<String, Cannot> {
    match exit_code(host, Program::Getent, &["passwd", name]).0 {
        Some(0) => {}
        Some(2) => return Ok("absent".to_string()),
        _ => return Err(Cannot::new("getent failed")),
    }
    let status = run_ok(host, Program::Passwd, &["-S", name], "passwd -S failed")?;
    let letter = passwd_shadow::status_letter(&status, name)?;
    const EXPIRY: &str = "cannot read the expiry date";
    let shadow = run_ok(host, Program::Getent, &["shadow", name], EXPIRY)?;
    let expiry = passwd_shadow::expiry(&shadow, name).map_err(|_| Cannot::new(EXPIRY))?;
    let today = host
        .now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Cannot::new("date failed"))?
        .as_secs()
        / 86_400;
    Ok(passwd_shadow::account_state(letter, expiry, today).to_string())
}

fn listening(host: &dyn Host, port: &str) -> Result<String, Cannot> {
    // parse_args checked the port, so this does not fail.
    let port: u16 = port
        .parse()
        .map_err(|_| Cannot::new("the port is not valid"))?;
    let out = run_ok(host, Program::Ss, &["-Hltn"], "ss failed")?;
    let (v4, v6) = match ss::listening(&out, port)? {
        ss::Listening::NotListening => return Ok("not-listening".to_string()),
        ss::Listening::LocalOnly => return Ok("local-only".to_string()),
        ss::Listening::NonLocal { v4, v6 } => (v4, v6),
    };
    let ruleset = run_ok(
        host,
        Program::Nft,
        &["list", "ruleset"],
        "nft list ruleset failed",
    )?;
    let firewall = nft::firewall(&ruleset, port, v4, v6)?;
    Ok(format!("non-local firewall={}", firewall.name()))
}

/// The format of `dpkg-query`, as the shell passes it in one word.
const DPKG_FORMAT: &str = "-f=${db:Status-Status} ${Version}\n";

fn package_version(host: &dyn Host, name: &str) -> Result<String, Cannot> {
    let out = match exit_code(host, Program::DpkgQuery, &["-W", DPKG_FORMAT, name]) {
        (Some(0), out) => out,
        // dpkg-query exits 1 when no package matches the name.
        (Some(1), _) => return Ok("not-installed".to_string()),
        _ => return Err(Cannot::new("dpkg-query failed")),
    };
    Ok(dpkg_status::package_version(&out)?.value().to_string())
}

fn helper_checksum(host: &dyn Host) -> Result<String, Cannot> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hasher = Sha256::new();
    host.read_no_follow(Path::new(HELPER_PATH), &mut |bytes| hasher.update(bytes))
        .map_err(|_| Cannot::new("sha256sum failed"))?;
    let mut hex = String::with_capacity(64);
    for b in hasher.finalize().iter() {
        hex.push(char::from(HEX[usize::from(b >> 4)]));
        hex.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    Ok(hex)
}

fn pending(host: &dyn Host) -> Result<String, Cannot> {
    let mut ids = BTreeSet::new();
    match host.plan_dirs(Path::new(STATE_DIR)) {
        // The folder of the nonce files has the form of a plan id, and is none.
        Ok(names) => ids.extend(
            names
                .into_iter()
                .filter(|n| valid_plan_id(n) && n != SIGNED_DIR),
        ),
        Err(_) => return Err(Cannot(format!("{STATE_DIR} is not a directory"))),
    }
    let units = run_ok(
        host,
        Program::Systemctl,
        &[
            "list-units",
            "--all",
            "--plain",
            "--no-legend",
            "--no-pager",
            "--type=timer",
            "seawall-reverse-*.timer",
        ],
        "systemctl list-units failed",
    )?;
    for line in units.split('\n') {
        // A failed unit can carry a mark in the first column, so the unit is the first of fields
        // 1 and 2 that ends in .timer.
        let unit = line
            .split([' ', '\t'])
            .filter(|f| !f.is_empty())
            .take(2)
            .find(|f| f.ends_with(".timer"));
        let id = unit
            .and_then(|u| u.strip_prefix("seawall-reverse-"))
            .and_then(|u| u.strip_suffix(".timer"));
        if let Some(id) = id.filter(|id| valid_plan_id(id)) {
            ids.insert(id.to_string());
        }
    }
    if ids.is_empty() {
        return Ok("none".to_string());
    }
    Ok(ids.into_iter().collect::<Vec<_>>().join("\n"))
}

/// The enrolled keys, `none`, or `invalid <reason>`: every outcome is a value.
fn approver_keys(host: &dyn Host) -> String {
    match host
        .approvers_file()
        .and_then(|bytes| approvers::parse(&bytes))
    {
        Ok(list) => approvers::approver_keys_value(&list),
        Err(e) => format!("invalid {}", e.reason()),
    }
}

fn os_release(host: &dyn Host) -> Result<String, Cannot> {
    let text = host
        .read_config(Path::new(OS_RELEASE))
        .map_err(|_| Cannot(format!("{OS_RELEASE} is missing or unreadable")))?;
    Ok(os_release::parse(&text)?.value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet};
    use std::io;
    use std::time::Duration;

    use crate::signature::testing;

    const MACHINES: [&str; 4] = [
        "debian-clean",
        "debian-planted",
        "ubuntu-clean",
        "ubuntu-planted",
    ];
    const DROP_INS: &str = "/etc/ssh/sshd_config.d/*.conf";

    /// A file of the range fixtures of crates/protocol.
    fn fixture(module: &str, name: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../protocol/tests/fixtures")
            .join(module)
            .join(name);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    fn fixture_names(module: &str, prefix: &str) -> Vec<String> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../protocol/tests/fixtures")
            .join(module);
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.starts_with(prefix))
            .collect();
        names.sort();
        names
    }

    /// How a fake program ends.
    #[derive(Clone)]
    enum Exit {
        Code(i32, String),
        Signal,
    }

    /// A machine in memory. A program with no entry is missing: it cannot be started.
    struct Fake {
        programs: HashMap<String, Exit>,
        files: HashMap<PathBuf, String>,
        /// Paths that exist but cannot be read, such as a link to nothing.
        unreadable: HashSet<PathBuf>,
        globs: HashMap<String, Vec<PathBuf>>,
        helper: Option<Vec<u8>>,
        plans: Option<Vec<String>>,
        now: SystemTime,
        read: RefCell<Vec<PathBuf>>,
        approvers: Result<Vec<u8>, ApproversError>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                programs: HashMap::new(),
                files: HashMap::new(),
                unreadable: HashSet::new(),
                globs: HashMap::new(),
                helper: None,
                plans: Some(Vec::new()),
                now: UNIX_EPOCH + Duration::from_secs(20_806 * 86_400 + 3600),
                read: RefCell::new(Vec::new()),
                approvers: Err(ApproversError::Missing),
            }
        }

        fn program(mut self, command: &str, code: i32, out: &str) -> Self {
            self.programs
                .insert(command.to_string(), Exit::Code(code, out.to_string()));
            self
        }

        fn signal(mut self, command: &str) -> Self {
            self.programs.insert(command.to_string(), Exit::Signal);
            self
        }

        fn file(mut self, path: &str, text: &str) -> Self {
            self.files.insert(PathBuf::from(path), text.to_string());
            self
        }

        fn unreadable(mut self, path: &str) -> Self {
            self.unreadable.insert(PathBuf::from(path));
            self
        }

        fn glob_to(mut self, pattern: &str, paths: &[&str]) -> Self {
            self.globs.insert(
                pattern.to_string(),
                paths.iter().map(PathBuf::from).collect(),
            );
            self
        }

        fn read(&self, fact: Fact, argument: Option<&str>) -> Result<String, String> {
            run_on(self, fact, argument).map_err(|Cannot(r)| r)
        }
    }

    impl Host for Fake {
        fn run(&self, program: Program, args: &[&str]) -> Result<Output, RunError> {
            let key = std::iter::once(program.name())
                .chain(args.iter().copied())
                .collect::<Vec<_>>()
                .join(" ");
            match self.programs.get(&key) {
                Some(Exit::Code(code, out)) => Ok(Output {
                    code: Some(*code),
                    stdout: run::text(out.as_bytes()),
                }),
                Some(Exit::Signal) => Ok(Output {
                    code: None,
                    stdout: String::new(),
                }),
                None => Err(RunError(io::Error::from(io::ErrorKind::NotFound))),
            }
        }

        fn read_config(&self, path: &Path) -> Result<String, FsError> {
            self.read.borrow_mut().push(path.to_path_buf());
            self.files
                .get(path)
                .cloned()
                .ok_or_else(|| FsError::Io(io::Error::from(io::ErrorKind::NotFound)))
        }

        fn glob(&self, pattern: &str) -> Vec<PathBuf> {
            self.globs
                .get(pattern)
                .cloned()
                .unwrap_or_else(|| vec![PathBuf::from(pattern)])
        }

        fn exists_or_link(&self, path: &Path) -> bool {
            self.files.contains_key(path) || self.unreadable.contains(path)
        }

        fn read_no_follow(&self, path: &Path, sink: &mut dyn FnMut(&[u8])) -> Result<(), FsError> {
            assert_eq!(path, Path::new(HELPER_PATH));
            let bytes = self.helper.as_ref().ok_or(FsError::NotRegular)?;
            for piece in bytes.chunks(3) {
                sink(piece);
            }
            Ok(())
        }

        fn plan_dirs(&self, dir: &Path) -> Result<Vec<String>, FsError> {
            assert_eq!(dir, Path::new(STATE_DIR));
            self.plans.clone().ok_or(FsError::NotDirectory)
        }

        fn now(&self) -> SystemTime {
            self.now
        }

        fn approvers_file(&self) -> Result<Vec<u8>, ApproversError> {
            self.approvers.clone()
        }
    }

    // --- os_release ------------------------------------------------------------------------

    #[test]
    fn os_release_reads_the_fixtures() {
        for machine in MACHINES {
            let fake = Fake::new().file(
                OS_RELEASE,
                &fixture("os_release", &format!("{machine}.os-release")),
            );
            let want = if machine.starts_with("debian") {
                "debian 13"
            } else {
                "ubuntu 24.04"
            };
            assert_eq!(fake.read(Fact::OsRelease, None).unwrap(), want, "{machine}");
        }
    }

    #[test]
    fn os_release_reasons() {
        assert_eq!(
            Fake::new().read(Fact::OsRelease, None).unwrap_err(),
            "/etc/os-release is missing or unreadable"
        );
        // The parser's reason holds the prefix once.
        let fake = Fake::new().file(OS_RELEASE, "VERSION_ID=13\n");
        assert_eq!(
            fake.read(Fact::OsRelease, None).unwrap_err(),
            "/etc/os-release: no ID line"
        );
    }

    // --- ssh_password_login ----------------------------------------------------------------

    fn sshd_t(triple: &str) -> String {
        let [p, k, u] = triple.split(' ').collect::<Vec<_>>()[..] else {
            panic!("{triple}");
        };
        format!(
            "port 22\npasswordauthentication {p}\nkbdinteractiveauthentication {k}\nusepam {u}\n"
        )
    }

    #[test]
    fn ssh_password_login_reads_the_fixtures() {
        for machine in MACHINES {
            let drop_ins = fixture_names("sshd", &format!("{machine}.sshd_config.d."));
            let paths: Vec<String> = drop_ins
                .iter()
                .map(|n| format!("/etc/ssh/sshd_config.d/{}", n.rsplit_once(".d.").unwrap().1))
                .collect();
            let mut fake = Fake::new()
                .program("sshd -T", 0, &fixture("sshd", &format!("{machine}.sshd-T")))
                .file(
                    SSHD_CONFIG,
                    &fixture("sshd", &format!("{machine}.sshd_config")),
                );
            for (name, path) in drop_ins.iter().zip(&paths) {
                fake = fake.file(path, &fixture("sshd", name));
            }
            let path_refs: Vec<&str> = paths.iter().map(String::as_str).collect();
            fake = fake.glob_to(DROP_INS, &path_refs);
            let planted = machine.ends_with("planted");
            let want = if planted { "enabled" } else { "disabled" };
            assert_eq!(
                fake.read(Fact::SshPasswordLogin, None).unwrap(),
                want,
                "{machine}"
            );
            if planted {
                // The global value decides: no file is read.
                assert!(fake.read.borrow().is_empty(), "{machine}");
            } else {
                let mut want_read = vec![PathBuf::from(SSHD_CONFIG)];
                want_read.extend(paths.iter().map(PathBuf::from));
                assert_eq!(*fake.read.borrow(), want_read, "{machine}");
            }
        }
    }

    #[test]
    fn ssh_password_login_program_failures() {
        for fake in [
            Fake::new(),
            Fake::new().program("sshd -T", 255, &sshd_t("no no yes")),
            Fake::new().signal("sshd -T"),
        ] {
            assert_eq!(
                fake.read(Fact::SshPasswordLogin, None).unwrap_err(),
                "sshd -T failed"
            );
        }
        let fake = Fake::new().program("sshd -T", 0, "passwordauthentication maybe\n");
        assert_eq!(
            fake.read(Fact::SshPasswordLogin, None).unwrap_err(),
            "sshd -T printed no single passwordauthentication, kbdinteractiveauthentication or usepam line"
        );
    }

    #[test]
    fn ssh_password_login_global_triples() {
        // "no yes yes" is enabled with no file read, even when the main file cannot be read.
        for (triple, want) in [
            ("yes no no", "enabled"),
            ("yes yes yes", "enabled"),
            ("no yes yes", "enabled"),
        ] {
            let fake = Fake::new().program("sshd -T", 0, &sshd_t(triple));
            assert_eq!(fake.read(Fact::SshPasswordLogin, None).unwrap(), want);
            assert!(fake.read.borrow().is_empty(), "{triple}");
        }
        for triple in ["no no yes", "no yes no", "no no no"] {
            let fake = Fake::new()
                .program("sshd -T", 0, &sshd_t(triple))
                .file(SSHD_CONFIG, "PasswordAuthentication no\n");
            assert_eq!(
                fake.read(Fact::SshPasswordLogin, None).unwrap(),
                "disabled",
                "{triple}"
            );
        }
    }

    #[test]
    fn ssh_password_login_unreadable_main_file() {
        let fake = Fake::new().program("sshd -T", 0, &sshd_t("no no yes"));
        assert_eq!(
            fake.read(Fact::SshPasswordLogin, None).unwrap_err(),
            SSHD_FILE
        );
    }

    #[test]
    fn ssh_password_login_follows_include_globs() {
        let base = Fake::new()
            .program("sshd -T", 0, &sshd_t("no no yes"))
            .file(
                SSHD_CONFIG,
                "Include /etc/ssh/d/*.conf\nInclude extra.conf\n",
            );
        let fake = Fake::new()
            .program("sshd -T", 0, &sshd_t("no no yes"))
            .file(SSHD_CONFIG, "Include /etc/ssh/d/*.conf\n")
            .glob_to(
                "/etc/ssh/d/*.conf",
                &["/etc/ssh/d/a.conf", "/etc/ssh/d/b.conf"],
            )
            .file("/etc/ssh/d/a.conf", "Port 22\n")
            .file(
                "/etc/ssh/d/b.conf",
                "Match User x\n  PasswordAuthentication yes\n",
            );
        assert_eq!(fake.read(Fact::SshPasswordLogin, None).unwrap(), "enabled");
        // A Match block with keyboard-interactive on and the global no no yes.
        let kbd = |triple: &str| {
            Fake::new()
                .program("sshd -T", 0, &sshd_t(triple))
                .file(SSHD_CONFIG, "Include kbd.conf\n")
                .file(
                    "/etc/ssh/kbd.conf",
                    "Match Group g\nKbdInteractiveAuthentication yes\n",
                )
                .read(Fact::SshPasswordLogin, None)
                .unwrap()
        };
        assert_eq!(kbd("no no yes"), "enabled");
        assert_eq!(kbd("no no no"), "disabled");
        // A pattern that matches nothing gives the pattern itself, which does not exist: skipped.
        assert_eq!(base.read(Fact::SshPasswordLogin, None).unwrap(), "disabled");
        // A link to nothing exists for [ -L ] and cannot be read.
        let dangling = Fake::new()
            .program("sshd -T", 0, &sshd_t("no no yes"))
            .file(SSHD_CONFIG, "Include dangling.conf\n")
            .unreadable("/etc/ssh/dangling.conf");
        assert_eq!(
            dangling.read(Fact::SshPasswordLogin, None).unwrap_err(),
            SSHD_FILE
        );
        // A configuration error of the parser goes through.
        let bad = Fake::new()
            .program("sshd -T", 0, &sshd_t("no no yes"))
            .file(SSHD_CONFIG, "Match all\nInclude x.conf\n");
        assert_eq!(
            bad.read(Fact::SshPasswordLogin, None).unwrap_err(),
            "an Include line inside a Match block"
        );
    }

    // --- sshd_option -----------------------------------------------------------------------

    #[test]
    fn sshd_option_reads_the_fixtures() {
        for machine in MACHINES {
            let fake =
                Fake::new().program("sshd -T", 0, &fixture("sshd", &format!("{machine}.sshd-T")));
            for (keyword, want) in [
                ("permitrootlogin", "without-password"),
                ("allowusers", "unset"),
                ("banner", "none"),
                ("listenaddress", "[::]:22\n0.0.0.0:22"),
                ("setenv", "set"),
                ("forcecommand", "none"),
            ] {
                assert_eq!(
                    fake.read(Fact::SshdOption, Some(keyword)).unwrap(),
                    want,
                    "{machine} {keyword}"
                );
            }
            // It reads no file.
            assert!(fake.read.borrow().is_empty(), "{machine}");
        }
    }

    #[test]
    fn sshd_option_reasons() {
        let read = |fake: Fake| fake.read(Fact::SshdOption, Some("banner")).unwrap_err();
        for fake in [
            Fake::new(),
            Fake::new().program("sshd -T", 255, "port 22\nbanner none\n"),
            Fake::new().signal("sshd -T"),
        ] {
            assert_eq!(read(fake), "sshd -T failed");
        }
        for (out, reason) in [
            ("", "sshd -T printed no port line"),
            ("banner none\n", "sshd -T printed no port line"),
            (
                "port 22\nbanner\n",
                "sshd -T printed a line of the keyword with no value",
            ),
            (
                "port 22\nbanner unset\n",
                "the value of the keyword is a word that reads as not set",
            ),
            // The value form refuses a control character.
            (
                "port 22\nbanner /etc/a\u{1b}b\n",
                "the value has an unexpected form",
            ),
        ] {
            assert_eq!(
                read(Fake::new().program("sshd -T", 0, out)),
                reason,
                "{out:?}"
            );
        }
    }

    #[test]
    fn sshd_option_output_limit() {
        // The value and its line feed fit in 64 KiB, one more byte does not.
        let read = |len: usize| {
            Fake::new()
                .program(
                    "sshd -T",
                    0,
                    &format!("port 22\nbanner {}\n", "a".repeat(len)),
                )
                .read(Fact::SshdOption, Some("banner"))
        };
        assert_eq!(read(64 * 1024 - 1).unwrap().len(), 64 * 1024 - 1);
        assert_eq!(
            read(64 * 1024).unwrap_err(),
            "the value has an unexpected form"
        );
    }

    // --- sshd_match_keywords ---------------------------------------------------------------

    #[test]
    fn sshd_match_keywords_reads_the_fixtures() {
        for machine in MACHINES {
            // No program is there, so the fact runs none.
            let mut fake = Fake::new().file(
                SSHD_CONFIG,
                &fixture("sshd", &format!("{machine}.sshd_config")),
            );
            let mut paths = Vec::new();
            for name in fixture_names("sshd", &format!("{machine}.sshd_config.d.")) {
                let path = format!(
                    "/etc/ssh/sshd_config.d/{}",
                    name.rsplit_once(".d.").unwrap().1
                );
                fake = fake.file(&path, &fixture("sshd", &name));
                paths.push(path);
            }
            let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
            fake = fake.glob_to(DROP_INS, &refs);
            assert_eq!(
                fake.read(Fact::SshdMatchKeywords, None).unwrap(),
                "none",
                "{machine}"
            );
            let mut want_read = vec![PathBuf::from(SSHD_CONFIG)];
            want_read.extend(paths.iter().map(PathBuf::from));
            assert_eq!(*fake.read.borrow(), want_read, "{machine}");
        }
    }

    #[test]
    fn sshd_match_keywords_follows_include_globs() {
        let fake = Fake::new()
            .file(
                SSHD_CONFIG,
                "Include d/*.conf\nInclude none.conf\nMatch User x\nBanner none\n",
            )
            .glob_to(
                "/etc/ssh/d/*.conf",
                &["/etc/ssh/d/a.conf", "/etc/ssh/d/b.conf"],
            )
            .file("/etc/ssh/d/a.conf", "Port 22\n")
            .file("/etc/ssh/d/b.conf", "Match all\nSKeyAuthentication yes\n");
        assert_eq!(
            fake.read(Fact::SshdMatchKeywords, None).unwrap(),
            "banner\nkbdinteractiveauthentication"
        );
    }

    #[test]
    fn sshd_match_keywords_reasons() {
        let read = |fake: Fake| fake.read(Fact::SshdMatchKeywords, None).unwrap_err();
        assert_eq!(read(Fake::new()), SSHD_FILE);
        // A link to nothing exists for [ -L ] and cannot be read.
        assert_eq!(
            read(
                Fake::new()
                    .file(SSHD_CONFIG, "Include dangling.conf\n")
                    .unreadable("/etc/ssh/dangling.conf")
            ),
            SSHD_FILE
        );
        assert_eq!(
            read(Fake::new().file(SSHD_CONFIG, "Match all\nInclude x.conf\n")),
            "an Include line inside a Match block"
        );
    }

    // --- account_state ---------------------------------------------------------------------

    fn account(name: &str, letter: &str, field8: &str) -> Fake {
        Fake::new()
            .program(
                &format!("getent passwd {name}"),
                0,
                &format!("{name}:x:1000:1000::/home/{name}:/bin/sh\n"),
            )
            .program(
                &format!("passwd -S {name}"),
                0,
                &format!("{name} {letter} 2026-01-01 0 99999 7 -1\n"),
            )
            .program(
                &format!("getent shadow {name}"),
                0,
                &format!("{name}:seawall-fixture-secret-0:20000:0:99999:7::{field8}:\n"),
            )
    }

    #[test]
    fn account_state_reads_the_fixtures() {
        let mut count = 0;
        for machine in MACHINES {
            for name in fixture_names("passwd_shadow", &format!("{machine}.passwd-S.")) {
                let user = name.rsplit('.').next().unwrap();
                let fake = Fake::new()
                    .program(&format!("getent passwd {user}"), 0, "x\n")
                    .program(
                        &format!("passwd -S {user}"),
                        0,
                        &fixture("passwd_shadow", &name),
                    )
                    .program(
                        &format!("getent shadow {user}"),
                        0,
                        &fixture("passwd_shadow", &format!("{machine}.shadow.{user}")),
                    );
                let value = fake.read(Fact::AccountState, Some(user)).unwrap();
                assert_eq!(value, "unlocked", "{name}");
                assert!(!value.contains("seawall-fixture-secret"));
                count += 1;
            }
        }
        assert_eq!(count, 6);
    }

    #[test]
    fn account_state_values() {
        let today = 20_806;
        assert_eq!(
            account("admin", "L", "1")
                .read(Fact::AccountState, Some("admin"))
                .unwrap(),
            "locked"
        );
        assert_eq!(
            account("admin", "L", &today.to_string())
                .read(Fact::AccountState, Some("admin"))
                .unwrap(),
            "locked"
        );
        for (letter, field8) in [
            ("L", "20807"),
            ("L", ""),
            ("L", "0"),
            ("P", "1"),
            ("NP", "1"),
        ] {
            assert_eq!(
                account("admin", letter, field8)
                    .read(Fact::AccountState, Some("admin"))
                    .unwrap(),
                "unlocked",
                "{letter} {field8}"
            );
        }
        let absent = Fake::new().program("getent passwd guest", 2, "");
        assert_eq!(
            absent.read(Fact::AccountState, Some("guest")).unwrap(),
            "absent"
        );
    }

    #[test]
    fn account_state_reasons() {
        for fake in [
            Fake::new(),
            Fake::new().program("getent passwd admin", 1, ""),
            Fake::new().program("getent passwd admin", 127, ""),
            Fake::new().signal("getent passwd admin"),
        ] {
            assert_eq!(
                fake.read(Fact::AccountState, Some("admin")).unwrap_err(),
                "getent failed"
            );
        }
        let fail = |fake: Fake| fake.read(Fact::AccountState, Some("admin")).unwrap_err();
        let mut f = account("admin", "L", "1");
        f.programs.remove("passwd -S admin");
        assert_eq!(fail(f), "passwd -S failed");
        assert_eq!(
            fail(account("admin", "L", "1").program("passwd -S admin", 0, "root L\n")),
            "passwd -S printed an unexpected form"
        );
        assert_eq!(
            fail(account("admin", "L", "1").program("getent shadow admin", 2, "")),
            "cannot read the expiry date"
        );
        assert_eq!(
            fail(account("admin", "L", "1x")),
            "cannot read the expiry date"
        );
        assert_eq!(
            fail(account("admin", "L", "1234567890")),
            "cannot read the expiry date"
        );
        let mut before = account("admin", "L", "1");
        before.now = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(fail(before), "date failed");
    }

    // --- package_version -------------------------------------------------------------------

    fn dpkg(name: &str) -> String {
        format!("dpkg-query -W {DPKG_FORMAT} {name}")
    }

    #[test]
    fn package_version_reads_the_fixtures() {
        for (machine, version) in [
            ("debian-planted", "1.0.15-1+deb13u2"),
            ("debian-clean", "1.1.3-0+deb13u1"),
            ("ubuntu-planted", "1.0.15-1build3"),
            ("ubuntu-clean", "1.0.15-1ubuntu0.2"),
        ] {
            let fake = Fake::new().program(
                &dpkg("libde265-0"),
                0,
                &fixture("dpkg_status", &format!("{machine}.dpkg.libde265-0")),
            );
            assert_eq!(
                fake.read(Fact::PackageVersion, Some("libde265-0")).unwrap(),
                version,
                "{machine}"
            );
        }
    }

    #[test]
    fn package_version_exit_codes_and_reasons() {
        let read = |fake: Fake| fake.read(Fact::PackageVersion, Some("vim"));
        assert_eq!(
            read(Fake::new().program(&dpkg("vim"), 1, "")).unwrap(),
            "not-installed"
        );
        for fake in [
            Fake::new(),
            Fake::new().program(&dpkg("vim"), 2, ""),
            Fake::new().signal(&dpkg("vim")),
        ] {
            assert_eq!(read(fake).unwrap_err(), "dpkg-query failed");
        }
        assert_eq!(
            read(Fake::new().program(&dpkg("vim"), 0, "half-installed 2:9.1-1\n")).unwrap_err(),
            "the package is in a state other than installed, not installed or config files"
        );
        assert_eq!(
            read(Fake::new().program(&dpkg("vim"), 0, "installed 1\ninstalled 2\n")).unwrap_err(),
            "the installed versions differ or have an unexpected form"
        );
        assert_eq!(
            read(Fake::new().program(&dpkg("vim"), 0, "config-files 1\n")).unwrap(),
            "not-installed"
        );
    }

    // --- listening -------------------------------------------------------------------------

    #[test]
    fn listening_reads_the_fixtures() {
        for machine in MACHINES {
            let fake = Fake::new()
                .program("ss -Hltn", 0, &fixture("ss", &format!("{machine}.ss")))
                .program(
                    "nft list ruleset",
                    0,
                    &fixture("nft", &format!("{machine}.nft")),
                );
            let read = |port| fake.read(Fact::Listening, Some(port)).unwrap();
            assert_eq!(read("22"), "non-local firewall=allowed", "{machine}");
            assert_eq!(read("53"), "local-only", "{machine}");
            let www = if machine.ends_with("planted") {
                "non-local firewall=allowed"
            } else {
                "not-listening"
            };
            assert_eq!(read("8080"), www, "{machine}");
        }
    }

    #[test]
    fn listening_reasons() {
        let ss = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n";
        let read = |fake: Fake| fake.read(Fact::Listening, Some("22"));
        for fake in [
            Fake::new(),
            Fake::new().program("ss -Hltn", 1, ss),
            Fake::new().signal("ss -Hltn"),
        ] {
            assert_eq!(read(fake).unwrap_err(), "ss failed");
        }
        assert_eq!(
            read(Fake::new().program("ss -Hltn", 0, "LISTEN 0 128 nowhere 0.0.0.0:*\n"))
                .unwrap_err(),
            "ss printed a local address of an unexpected form"
        );
        assert_eq!(
            read(Fake::new().program("ss -Hltn", 0, ss)).unwrap_err(),
            "nft list ruleset failed"
        );
        assert_eq!(
            read(
                Fake::new()
                    .program("ss -Hltn", 0, ss)
                    .program("nft list ruleset", 1, "")
            )
            .unwrap_err(),
            "nft list ruleset failed"
        );
        assert_eq!(
            read(Fake::new().program("ss -Hltn", 0, ss).program(
                "nft list ruleset",
                0,
                "table inet f {\n"
            ))
            .unwrap_err(),
            "nft printed a ruleset of an unexpected form"
        );
        // No ruleset: nothing filters the port.
        assert_eq!(
            read(
                Fake::new()
                    .program("ss -Hltn", 0, ss)
                    .program("nft list ruleset", 0, "")
            )
            .unwrap(),
            "non-local firewall=allowed"
        );
    }

    // --- helper_checksum -------------------------------------------------------------------

    #[test]
    fn helper_checksum_hashes_the_file() {
        let mut fake = Fake::new();
        fake.helper = Some(b"abc".to_vec());
        assert_eq!(
            fake.read(Fact::HelperChecksum, None).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut big = Fake::new();
        big.helper = Some(vec![7u8; 200_000]);
        assert_eq!(
            big.read(Fact::HelperChecksum, None).unwrap(),
            protocol::sums::sha256_hex(&[7u8; 200_000])
        );
        assert_eq!(
            Fake::new().read(Fact::HelperChecksum, None).unwrap_err(),
            "sha256sum failed"
        );
    }

    // --- pending ---------------------------------------------------------------------------

    const LIST_UNITS: &str = "systemctl list-units --all --plain --no-legend --no-pager --type=timer seawall-reverse-*.timer";

    #[test]
    fn pending_merges_and_sorts() {
        let mut fake = Fake::new().program(
            LIST_UNITS,
            0,
            "seawall-reverse-p1.timer loaded active waiting Reverse\n\
             \u{25cf} seawall-reverse-a1.timer loaded failed failed Reverse\n\
             seawall-reverse-bad.id.timer loaded active waiting x\n\
             seawall-reverse-.timer loaded active waiting x\n\
             other.timer loaded active waiting x\n\
             x y seawall-reverse-third.timer\n\
             seawall-reverse-Z9.timer\n",
        );
        // The folder of the nonce files is no plan.
        fake.plans = Some(vec![
            "p1".into(),
            "b2".into(),
            "0bad".into(),
            "_c".into(),
            "signed".into(),
        ]);
        assert_eq!(
            fake.read(Fact::Pending, None).unwrap(),
            "Z9\n_c\na1\nb2\np1"
        );
        let none = Fake::new().program(LIST_UNITS, 0, "");
        assert_eq!(none.read(Fact::Pending, None).unwrap(), "none");
    }

    #[test]
    fn pending_reasons() {
        let mut not_dir = Fake::new().program(LIST_UNITS, 0, "");
        not_dir.plans = None;
        assert_eq!(
            not_dir.read(Fact::Pending, None).unwrap_err(),
            "/var/lib/seawall-target is not a directory"
        );
        for fake in [
            Fake::new(),
            Fake::new().program(LIST_UNITS, 1, ""),
            Fake::new().signal(LIST_UNITS),
        ] {
            assert_eq!(
                fake.read(Fact::Pending, None).unwrap_err(),
                "systemctl list-units failed"
            );
        }
    }

    // --- approver_keys ---------------------------------------------------------------------

    fn approvers(text: Result<&str, ApproversError>) -> Fake {
        let mut fake = Fake::new();
        fake.approvers = text.map(|t| t.as_bytes().to_vec());
        fake
    }

    #[test]
    fn approver_keys_prints_the_enrolled_keys() {
        let alice = fixture("sshsig", "approver.pub");
        let bob = fixture("sshsig", "second.pub");
        let fingerprint = |name: &str| {
            fixture("sshsig", &format!("{name}.fingerprint"))
                .split(' ')
                .nth(1)
                .unwrap()
                .to_string()
        };
        let two = format!("# approvers\nalice {alice}bob-2 {bob}");
        assert_eq!(
            approvers(Ok(&two)).read(Fact::ApproverKeys, None).unwrap(),
            format!(
                "alice {}\nbob-2 {}",
                fingerprint("approver"),
                fingerprint("second")
            )
        );
        for text in ["", "# no key yet\n"] {
            assert_eq!(
                approvers(Ok(text)).read(Fact::ApproverKeys, None).unwrap(),
                "none",
                "{text:?}"
            );
        }
    }

    #[test]
    fn approver_keys_prints_each_invalid_reason() {
        let alice = fixture("sshsig", "approver.pub");
        let many: String = (0..65u8)
            .map(|i| format!("k{i} {}\n", testing::public_line(i)))
            .collect();
        let cases = [
            (Ok("alice\n".to_string()), "bad_line"),
            (
                Ok(format!("alice {alice}").trim_end().to_string()),
                "bad_line",
            ),
            (Ok(many), "too_many"),
            (Ok(format!("alice {alice}alice {alice}")), "duplicate_id"),
            (Ok(format!("alice {alice}bob {alice}")), "duplicate_key"),
            (Ok("#".repeat(70 * 1024)), "too_big"),
            (Err(ApproversError::Missing), "missing"),
            (Err(ApproversError::NotRegular), "not_regular"),
            (Err(ApproversError::BadOwner), "bad_owner"),
            (Err(ApproversError::BadMode), "bad_mode"),
        ];
        for (text, reason) in cases {
            let fake = approvers(text.as_deref().map_err(|e| *e));
            assert_eq!(
                fake.read(Fact::ApproverKeys, None).unwrap(),
                format!("invalid {reason}")
            );
        }
    }

    // --- the value check -------------------------------------------------------------------

    #[test]
    fn a_value_of_another_form_is_not_printed() {
        // The parser keeps the characters of a version, the value form wants a Debian version.
        let fake = Fake::new().program(&dpkg("vim"), 0, "installed 1.0-\n");
        assert_eq!(
            fake.read(Fact::PackageVersion, Some("vim")).unwrap_err(),
            "the value has an unexpected form"
        );
        // A value longer than the output limit.
        let mut long = Fake::new().program(LIST_UNITS, 0, "");
        long.plans = Some((0..2000).map(|i| format!("p{i:063}")).collect());
        assert_eq!(
            long.read(Fact::Pending, None).unwrap_err(),
            "the value has an unexpected form"
        );
        let mut fits = Fake::new().program(LIST_UNITS, 0, "");
        fits.plans = Some((0..100).map(|i| format!("p{i:063}")).collect());
        assert!(fits.read(Fact::Pending, None).is_ok());
    }

    // --- batch -----------------------------------------------------------------------------

    fn entry(fact: Fact, argument: Option<&str>) -> BatchEntry {
        BatchEntry::Fact {
            fact,
            argument: argument.map(str::to_string),
        }
    }

    /// A host with `os_release` that reads and `pending` that cannot.
    fn batch_host() -> Fake {
        let mut fake = Fake::new().file(
            OS_RELEASE,
            &fixture("os_release", "debian-clean.os-release"),
        );
        fake.plans = None;
        fake
    }

    /// A clock that reads `t0` for its first `early` calls and `t0 + late` after them.
    fn clock(early: usize, late: Duration) -> impl FnMut() -> Instant {
        let t0 = Instant::now();
        let mut calls = 0;
        move || {
            calls += 1;
            if calls <= early { t0 } else { t0 + late }
        }
    }

    fn run_batch(host: &Fake, entries: &[BatchEntry], now: impl FnMut() -> Instant) -> String {
        let mut out = Vec::new();
        batch_on(host, entries, &mut out, now).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_batch_prints_each_entry_in_order() {
        let entries = [
            entry(Fact::OsRelease, None),
            BatchEntry::Unknown,
            entry(Fact::Pending, None),
        ];
        let out = run_batch(&batch_host(), &entries, clock(usize::MAX, Duration::ZERO));
        let cannot =
            "seawall-helper: cannot read pending: /var/lib/seawall-target is not a directory";
        let want = format!(
            "#seawall 1 0 9\ndebian 13\n#seawall 2 64 28\nseawall-helper: unknown fact\n#seawall 3 1 {}\n{cannot}\n",
            cannot.len()
        );
        assert_eq!(out, want);
        let parsed = batch::parse_output(out.as_bytes()).unwrap();
        let statuses: Vec<EntryStatus> = parsed.iter().map(|e| e.status).collect();
        assert_eq!(
            statuses,
            [EntryStatus::Ok, EntryStatus::Refused, EntryStatus::Cannot]
        );
    }

    #[test]
    fn a_batch_value_is_the_single_inspect_value() {
        let fake = batch_host().program(LIST_UNITS, 0, "");
        let mut multi = fake;
        multi.plans = Some(vec!["p1".to_string(), "p2".to_string()]);
        let out = run_batch(
            &multi,
            &[entry(Fact::Pending, None), entry(Fact::Pending, None)],
            clock(usize::MAX, Duration::ZERO),
        );
        assert_eq!(out, "#seawall 1 0 5\np1\np2\n#seawall 2 0 5\np1\np2\n");
        assert_eq!(multi.read(Fact::Pending, None).unwrap(), "p1\np2");
    }

    #[test]
    fn a_failed_sshd_option_does_not_stop_the_batch() {
        let fake = Fake::new().program("sshd -T", 0, "port 22\nport 2222\nallowgroups unset\n");
        let out = run_batch(
            &fake,
            &[
                entry(Fact::SshdOption, Some("allowgroups")),
                entry(Fact::SshdOption, Some("port")),
            ],
            clock(usize::MAX, Duration::ZERO),
        );
        let cannot = "seawall-helper: cannot read sshd_option: the value of the keyword is a word that reads as not set";
        assert_eq!(
            out,
            format!(
                "#seawall 1 1 {}\n{cannot}\n#seawall 2 0 7\n22\n2222\n",
                cannot.len()
            )
        );
    }

    #[test]
    fn entries_after_the_deadline_are_skipped() {
        let entries = [
            entry(Fact::OsRelease, None),
            BatchEntry::Unknown,
            entry(Fact::OsRelease, None),
            entry(Fact::Pending, None),
        ];
        // The first reading sets the deadline, the second starts entry 1, then the clock is at
        // the deadline.
        let out = run_batch(
            &batch_host(),
            &entries,
            clock(2, Duration::from_secs(DEADLINE_SECONDS)),
        );
        assert_eq!(
            out,
            "#seawall 1 0 9\ndebian 13\n#seawall 2 skipped 0\n\n#seawall 3 skipped 0\n\n#seawall 4 skipped 0\n\n"
        );
        // One second before the deadline, every entry still starts.
        let out = run_batch(
            &batch_host(),
            &entries,
            clock(1, Duration::from_secs(DEADLINE_SECONDS - 1)),
        );
        let parsed = batch::parse_output(out.as_bytes()).unwrap();
        assert_eq!(parsed.len(), 4);
        assert!(parsed.iter().all(|e| e.status != EntryStatus::Skipped));
        // Skipped from the first entry on, the unknown fact included.
        let out = run_batch(
            &batch_host(),
            &[BatchEntry::Unknown],
            clock(1, Duration::from_secs(DEADLINE_SECONDS + 1)),
        );
        assert_eq!(out, "#seawall 1 skipped 0\n\n");
    }

    /// A writer that takes `room` bytes and then fails, as a closed pipe does.
    struct Closed {
        room: usize,
    }

    impl Write for Closed {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.room == 0 {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            let n = buf.len().min(self.room);
            self.room -= n;
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_failed_write_stops_the_batch() {
        let entries = [entry(Fact::OsRelease, None), entry(Fact::OsRelease, None)];
        for room in [0, 5, 20] {
            let mut out = Closed { room };
            let err = batch_on(
                &batch_host(),
                &entries,
                &mut out,
                clock(usize::MAX, Duration::ZERO),
            )
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe, "{room}");
        }
    }
}
