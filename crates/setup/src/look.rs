//! The look before the first change. For each part, it gives the steps that are still to do. It stops
//! when it finds something that neither this program nor the guide of this version leaves there, so
//! the program never replaces a file or an account that it does not know.

use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use protocol::recipe::HELPER_PATH;
use protocol::setup_file::{MAX_SETUP_FILE, READ_ACCOUNT, SetupFile};
use protocol::sums::{Arch, HelperSums, SumMatch, sha256_hex};
use protocol::tables::{UNITS_DIR, WANTS_DIR};

use crate::Stop;
use crate::parts::{
    Account, HELPER_MODE, KEY_FILE, KEY_FILE_MODE, LOGIN_DIR, PARTS, Part, READ_HOME, SSH_DIR,
    Step, TARGET_DIR, UNIT_MODE, Unit,
};
use crate::system::System;

/// The programs that the install or the services need, each with its package.
const NEEDED: [(&str, &str); 6] = [
    ("useradd", "passwd"),
    ("systemctl", "systemd"),
    ("runuser", "util-linux"),
    ("sshd", "openssh-server"),
    ("ss", "iproute2"),
    ("nft", "nftables"),
];

/// The folders that must be folders of root when they are there.
const FOLDERS: [&str; 10] = [
    "/etc",
    "/etc/systemd",
    UNITS_DIR,
    WANTS_DIR,
    "/usr/local",
    "/usr/local/sbin",
    TARGET_DIR,
    LOGIN_DIR,
    READ_HOME,
    SSH_DIR,
];

/// The account of the write key, which only the guide makes.
const WRITE_ACCOUNT: &str = "seawall-write";

/// The permission rule of an earlier version, with which the old way in still works.
const OLD_SUDO_RULE: &str = "/etc/sudoers.d/seawall";

/// What the program installs: the setup file and the helper of its version.
#[derive(Debug, Clone)]
pub struct Sources {
    /// The setup file.
    pub setup: SetupFile,
    /// The bytes of the helper, which match `SHA256SUMS`.
    pub helper: Vec<u8>,
}

impl Sources {
    /// Reads the setup file, and the helper of the architecture `arch` from the `helper/` folder of
    /// the version. The printed commands install the units of this folder, so they must be the ones
    /// that this program holds.
    pub fn read(setup: &Path, folder: &Path, arch: &str) -> Result<Self, Stop> {
        let mut bytes = Vec::new();
        File::open(setup)
            .and_then(|file| file.take(MAX_SETUP_FILE as u64 + 1).read_to_end(&mut bytes))
            .map_err(|e| unreadable(setup, &e))?;
        let setup = SetupFile::parse(&bytes).map_err(|e| {
            Stop::new(
                "setup_file_invalid",
                format!(
                    "{}: {e}. Make a new one with \"seawall target setup <name>\".",
                    setup.display()
                ),
            )
        })?;
        for (name, text) in PARTS
            .iter()
            .flat_map(|part| part.units)
            .flat_map(Unit::files)
        {
            let path = folder.join(name);
            let found = fs::read(&path).map_err(|e| missing_source(&path, &e))?;
            if found != text.as_bytes() {
                return Err(not_this_version(&path));
            }
        }
        let arch = Arch::ALL
            .into_iter()
            .find(|known| known.name() == arch)
            .ok_or_else(|| Stop::new("helper_missing", format!("no helper runs on {arch}")))?;
        let sums_path = folder.join("SHA256SUMS");
        let sums = fs::read_to_string(&sums_path).map_err(|e| missing_source(&sums_path, &e))?;
        let sums = HelperSums::parse(&sums, "")
            .map_err(|e| Stop::new("file_differs", format!("{}: {e}", folder.display())))?;
        let path = folder.join(arch.file_name());
        let helper = fs::read(&path).map_err(|e| missing_source(&path, &e))?;
        if sums.matches(&sha256_hex(&helper)) != SumMatch::Current(arch) {
            return Err(not_this_version(&path));
        }
        Ok(Self { setup, helper })
    }
}

fn unreadable(path: &Path, error: &io::Error) -> Stop {
    Stop::new("io_error", format!("{}: {error}", path.display()))
}

fn missing_source(path: &Path, error: &io::Error) -> Stop {
    let text = format!(
        "{}: {error}. Start this program in the helper/ folder of its version, with the helper and \
         SHA256SUMS in it.",
        path.display()
    );
    Stop::new("io_error", text)
}

fn not_this_version(path: &Path) -> Stop {
    let text = format!(
        "{} is not the file of this version. Copy the whole helper/ folder of the version again.",
        path.display()
    );
    Stop::new("file_differs", text)
}

/// The steps that are still to do, for each part of [`PARTS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Look {
    steps: Vec<Vec<Step>>,
}

impl Look {
    /// Looks at the whole server. Changes nothing.
    pub fn new<S: System>(system: &S, sources: &Sources) -> Result<Self, Stop> {
        if !system.is_root() {
            let text = "start this program as root, for example with sudo";
            return Err(Stop::new("not_root", text));
        }
        for (program, package) in NEEDED {
            if system.program(program).is_none() {
                let text = format!("{program} is not there. Install the package {package} first.");
                return Err(Stop::new("program_missing", text));
            }
        }
        let look = Looking {
            system,
            sources,
            accounts: Accounts::read(system)?,
        };
        if look.meta(OLD_SUDO_RULE)?.is_some() {
            return Err(earlier_version(OLD_SUDO_RULE, true));
        }
        for folder in FOLDERS {
            look.folder(folder)?;
        }
        let steps = PARTS
            .iter()
            .map(|part| look.to_do(part))
            .collect::<Result<_, _>>()?;
        Ok(Self { steps })
    }

    /// The steps of the part at this place that are still to do.
    pub fn to_do(&self, part: usize) -> &[Step] {
        self.steps.get(part).map_or(&[], Vec::as_slice)
    }

    /// Whether the part at this place is there with everything in the right form.
    pub fn installed(&self, part: usize) -> bool {
        self.to_do(part).is_empty()
    }
}

/// What stops the program at a file of another version. The section of the guide for a server with the
/// fixes installs every reader, so a server without them gets another one.
fn earlier_version(path: &str, fixes: bool) -> Stop {
    let section = if fixes {
        "Replace an earlier helper"
    } else {
        "Replace the helper of the setup program"
    };
    let text = format!(
        "{path} is there, and not as this version installs it. Nothing was changed. If another \
         version of Seawall left it, do \"{section}\" in helper/install.md. Otherwise find out who \
         made it."
    );
    Stop::new("file_differs", text)
}

struct Looking<'a, S> {
    system: &'a S,
    sources: &'a Sources,
    accounts: Accounts,
}

impl<S: System> Looking<'_, S> {
    /// The steps of the part that are still to do. After a step that writes a unit, the sockets of the
    /// part start again, because systemd has not read the new file yet.
    fn to_do(&self, part: &Part) -> Result<Vec<Step>, Stop> {
        let mut to_do = Vec::new();
        for step in part.steps() {
            let units_wait = matches!(step, Step::Enable(_))
                && to_do.iter().any(|step| matches!(step, Step::Units(_)));
            if !self.done(&step)? || units_wait {
                to_do.push(step);
            }
        }
        Ok(to_do)
    }

    /// Whether the step has its whole result. An error for a result that is not of this version.
    fn done(&self, step: &Step) -> Result<bool, Stop> {
        match step {
            Step::Folders(folders, group, mode) => {
                let mut done = true;
                for folder in *folders {
                    let found = self.folder(folder)?;
                    let right = found.is_some_and(|meta| {
                        self.accounts.gid(group) == Some(self.system.owner(folder, &meta).1)
                            && mode_of(&meta) == *mode
                    });
                    done &= right;
                }
                Ok(done)
            }
            Step::Account(account) => self.accounts.has(account),
            Step::Helper => self.file(HELPER_PATH, &self.sources.helper, HELPER_MODE),
            Step::Units(units) => {
                let mut done = true;
                for (name, text) in units.iter().flat_map(Unit::files) {
                    done &=
                        self.file(&format!("{UNITS_DIR}/{name}"), text.as_bytes(), UNIT_MODE)?;
                }
                Ok(done)
            }
            Step::Enable(units) => {
                let mut done = true;
                for unit in *units {
                    let socket = unit.socket_file();
                    // Without its link, the socket can still run with an older unit.
                    let link = self.meta(&unit.start_link())?;
                    // The link and the socket file stay when the socket stops. One call for each
                    // socket, because `is-active` takes one active unit of several as enough.
                    done &= link.is_some()
                        && self.meta(&unit.socket_path())?.is_some()
                        && self
                            .system
                            .run("systemctl", &["is-active", "--quiet", &socket])
                            .is_ok();
                }
                Ok(done)
            }
            Step::KeyFile => self.key_file(),
        }
    }

    /// The path itself, not what a link names. `None` when it is not there.
    fn meta(&self, path: &str) -> Result<Option<Metadata>, Stop> {
        match fs::symlink_metadata(self.system.path(path)) {
            Ok(meta) => Ok(Some(meta)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(unreadable(Path::new(path), &e)),
        }
    }

    fn folder(&self, path: &str) -> Result<Option<Metadata>, Stop> {
        let meta = self.meta(path)?;
        if let Some(meta) = &meta
            && (!meta.is_dir() || self.system.owner(path, meta).0 != 0)
        {
            let text = format!(
                "{path} is a link or not a folder of root, so another account could change what \
                 is in it. Nothing was changed."
            );
            return Err(Stop::new("file_differs", text));
        }
        Ok(meta)
    }

    /// Whether a file of root has these bytes and this mode.
    fn file(&self, path: &str, bytes: &[u8], mode: u32) -> Result<bool, Stop> {
        let Some(meta) = self.meta(path)? else {
            return Ok(false);
        };
        let form =
            meta.is_file() && self.system.owner(path, &meta) == (0, 0) && mode_of(&meta) == mode;
        if !form || meta.len() != bytes.len() as u64 || self.read(path)? != bytes {
            let fixes = line_of(&self.accounts.passwd, WRITE_ACCOUNT).is_some();
            return Err(earlier_version(path, fixes));
        }
        Ok(true)
    }

    /// Whether the key file has its line. An empty one is not written yet: the commands by hand make it
    /// first and fill it in after that.
    fn key_file(&self) -> Result<bool, Stop> {
        let Some(meta) = self.meta(KEY_FILE)? else {
            return Ok(false);
        };
        let line = format!("{}\n", self.sources.setup.authorized_key());
        let (uid, gid) = self.system.owner(KEY_FILE, &meta);
        let form = meta.is_file()
            && uid == 0
            && self.accounts.gid(READ_ACCOUNT) == Some(gid)
            && mode_of(&meta) == KEY_FILE_MODE;
        if form && meta.len() == 0 {
            return Ok(false);
        }
        if !form || self.read(KEY_FILE)? != line.as_bytes() {
            let text = format!(
                "{KEY_FILE} is there with another key or in another form. Nothing was changed. To \
                 put in the key of the setup file, do step 5 of helper/install.md."
            );
            return Err(Stop::new("file_differs", text));
        }
        Ok(true)
    }

    fn read(&self, path: &str) -> Result<Vec<u8>, Stop> {
        fs::read(self.system.path(path)).map_err(|e| unreadable(Path::new(path), &e))
    }
}

fn mode_of(meta: &Metadata) -> u32 {
    meta.permissions().mode() & 0o7777
}

/// The accounts and groups of the server: the lines of its three files, split into their fields.
struct Accounts {
    passwd: Vec<Vec<String>>,
    group: Vec<Vec<String>>,
    shadow: Vec<Vec<String>>,
}

impl Accounts {
    fn read<S: System>(system: &S) -> Result<Self, Stop> {
        let read = |path: &str| {
            let bytes = fs::read(system.path(path)).map_err(|e| unreadable(Path::new(path), &e))?;
            let text = String::from_utf8_lossy(&bytes);
            let fields = |line: &str| line.split(':').map(str::to_string).collect();
            Ok(text.lines().map(fields).collect())
        };
        Ok(Self {
            passwd: read("/etc/passwd")?,
            group: read("/etc/group")?,
            shadow: read("/etc/shadow")?,
        })
    }

    fn gid(&self, group: &str) -> Option<u32> {
        gid(&self.group, group)
    }

    /// Whether the account is there in the right form, alone in the group of its name and in no other.
    fn has(&self, account: &Account) -> Result<bool, Stop> {
        let name = account.name;
        let differs = |what: &str, repair: &str| {
            let text = format!("{what}. Nothing was changed. {repair}");
            Err(Stop::new("account_differs", text))
        };
        let look = "If an earlier version of Seawall made the account, do \"Replace an earlier \
                    helper\" in helper/install.md. Otherwise find out who made it.";
        let Some(entry) = line_of(&self.passwd, name) else {
            if self.gid(name).is_some() {
                return differs(
                    &format!("the group {name} is there without its account"),
                    &format!("Remove the group with \"groupdel {name}\", then start again."),
                );
            }
            return Ok(false);
        };
        let field = |at: usize| entry.get(at).map_or("", String::as_str);
        if field(2) == "0" || field(5) != account.home || field(6) != account.shell {
            return differs(
                &format!("the account {name} has another home folder, login shell or user id"),
                look,
            );
        }
        let password = line_of(&self.shadow, name)
            .and_then(|line| line.get(1))
            .map_or("", String::as_str);
        match account.password {
            Some(right) if password != right => {
                return differs(
                    &format!("the password field of the account {name} is not \"{right}\""),
                    &format!("Set it with \"usermod -p '{right}' {name}\", then start again."),
                );
            }
            // No password matches a field that starts with one of these.
            None if !password.starts_with(['!', '*']) => {
                return differs(&format!("the account {name} can have a password"), look);
            }
            _ => {}
        }
        let own = self.gid(name);
        let in_own = own.is_some_and(|gid| field(3) == gid.to_string());
        let others = self.passwd.iter().any(|line| {
            line.first().is_some_and(|other| other != name) && line.get(3) == entry.get(3)
        });
        // The first group for which this holds for one of its members.
        let group_with = |holds: &dyn Fn(&str, &str) -> bool| {
            self.group.iter().find_map(|line| {
                let group = line.first()?;
                let mut members = line.get(3)?.split(',');
                members
                    .any(|member| !member.is_empty() && holds(group, member))
                    .then_some(group)
            })
        };
        if !in_own || others || group_with(&|group, _| group == name).is_some() {
            return differs(
                &format!("the account {name} is not alone in a group of its name"),
                look,
            );
        }
        if let Some(group) = group_with(&|_, member| member == name) {
            return differs(
                &format!("the account {name} is also in the group {group}"),
                &format!(
                    "If you do not know why, find out who added it. If it is there for AllowGroups \
                     of the SSH server, add the group {name} to AllowGroups instead and reload the \
                     SSH server. Then take the account out with \"gpasswd -d {name} {group}\" and \
                     start again."
                ),
            );
        }
        Ok(true)
    }
}

fn line_of<'a>(lines: &'a [Vec<String>], name: &str) -> Option<&'a Vec<String>> {
    lines
        .iter()
        .find(|line| line.first().is_some_and(|first| first == name))
}

fn gid(lines: &[Vec<String>], group: &str) -> Option<u32> {
    line_of(lines, group)?.get(2)?.parse().ok()
}

/// The id of a group of the server, for a file that belongs to it.
pub fn group_id<S: System>(system: &S, group: &str) -> io::Result<u32> {
    let path: PathBuf = system.path("/etc/group");
    let text = fs::read(path)?;
    let text = String::from_utf8_lossy(&text);
    let lines: Vec<Vec<String>> = text
        .lines()
        .map(|line| line.split(':').map(str::to_string).collect())
        .collect();
    gid(&lines, group).ok_or_else(|| io::Error::other(format!("there is no group {group}")))
}
