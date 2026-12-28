//! The parts that a person can accept, in one table, and the steps of each part. The screens, the
//! installer, the printed commands and the look read them from here, so a new account or a new service
//! is one more entry.

use protocol::recipe::HELPER_PATH;
use protocol::setup_file::READ_ACCOUNT;
use protocol::tables::{
    CHECK_ACCOUNT, FILES_ACCOUNT, READ_FIREWALL_ACCOUNT, READ_SSH_ACCOUNT, UNITS_DIR, WANTS_DIR,
};

/// The folder of Seawall on a server.
pub const TARGET_DIR: &str = "/etc/seawall-target";
/// The folder of the login folders.
pub const LOGIN_DIR: &str = "/etc/seawall-target/login";
/// The login folder of the account of the read key.
pub const READ_HOME: &str = "/etc/seawall-target/login/seawall-read";
/// The folder of the key file.
pub const SSH_DIR: &str = "/etc/seawall-target/login/seawall-read/.ssh";
/// The key file.
pub const KEY_FILE: &str = "/etc/seawall-target/login/seawall-read/.ssh/authorized_keys";
/// The folder of the sockets, which systemd makes.
pub const SOCKET_DIR: &str = "/run/seawall-target";
/// The mode of the key file.
pub const KEY_FILE_MODE: u32 = 0o640;
/// The mode of a unit file.
pub const UNIT_MODE: u32 = 0o644;
/// The mode of the helper.
pub const HELPER_MODE: u32 = 0o755;

/// An account that a part makes, with a group of the same name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Account {
    /// The name.
    pub name: &'static str,
    /// The home folder.
    pub home: &'static str,
    /// The login shell.
    pub shell: &'static str,
    /// The password field. `None` for the one that `useradd` writes.
    pub password: Option<&'static str>,
}

impl Account {
    /// An account for a service, with no login.
    const fn service(name: &'static str) -> Self {
        Self {
            name,
            home: "/nonexistent",
            shell: "/usr/sbin/nologin",
            password: None,
        }
    }

    /// The words of `useradd`.
    pub fn words(&self) -> Vec<&'static str> {
        let mut words = vec![
            "--system",
            "--user-group",
            "--no-create-home",
            "--home-dir",
            self.home,
            "--shell",
            self.shell,
        ];
        if let Some(password) = self.password {
            words.extend(["--password", password]);
        }
        words.push(self.name);
        words
    }
}

/// A socket with its service: the two unit files, as `helper/` has them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unit {
    /// The name of the socket, such as `read-ssh`.
    pub name: &'static str,
    /// The text of the socket unit.
    pub socket: &'static str,
    /// The text of the service unit.
    pub service: &'static str,
}

impl Unit {
    /// The file name of the socket unit.
    pub fn socket_file(&self) -> String {
        format!("seawall-{}.socket", self.name)
    }

    /// The file name of the service unit.
    pub fn service_file(&self) -> String {
        format!("seawall-{}@.service", self.name)
    }

    /// The name of every instance of the service, as `systemctl` takes it.
    pub fn instances(&self) -> String {
        format!("seawall-{}@*.service", self.name)
    }

    /// The two files, each with its name and its text.
    pub fn files(&self) -> [(String, &'static str); 2] {
        [
            (self.socket_file(), self.socket),
            (self.service_file(), self.service),
        ]
    }

    /// The link with which the socket starts with the server.
    pub fn start_link(&self) -> String {
        format!("{WANTS_DIR}/{}", self.socket_file())
    }

    /// The socket file in [`SOCKET_DIR`].
    pub fn socket_path(&self) -> String {
        format!("{SOCKET_DIR}/{}.sock", self.name)
    }
}

/// The unit of a socket, with its files from `helper/`.
macro_rules! unit {
    ($name:literal) => {
        Unit {
            name: $name,
            socket: include_str!(concat!("../../../helper/seawall-", $name, ".socket")),
            service: include_str!(concat!("../../../helper/seawall-", $name, "@.service")),
        }
    };
}

/// A part that a person accepts or declines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    /// The name, as the fact `parts` prints it.
    pub name: &'static str,
    /// The title of the screen.
    pub title: &'static str,
    /// What comes onto the server.
    pub what: &'static str,
    /// What it is for, and what does not work without it.
    pub why: &'static str,
    /// The rights of its services.
    pub rights: &'static str,
    /// What a fault or a stolen key gives.
    pub risk: &'static str,
    /// Its accounts.
    pub accounts: &'static [Account],
    /// Its sockets with their services.
    pub units: &'static [Unit],
    /// The words of `inspect` for the calls after the install: one for each service.
    pub calls: &'static [&'static [&'static str]],
}

/// The parts, in the order of the questions. The first one has the helper, the login folder and the key
/// file too, and the others need it, because only its service can open their sockets.
pub const PARTS: [Part; 4] = [
    Part {
        name: "checks",
        title: "Checks",
        what: "A login account \"seawall-read\" for one SSH key, an account \"seawall-check\" with \
               no login, the program /usr/local/sbin/seawall-helper, and one service.",
        why: "Seawall logs in with this key and asks for facts, such as the release of the system.",
        rights: "None. The service sees what every account on this server can see.",
        risk: "Somebody who steals the key can read these facts, and those of the other parts that \
               you install. The key starts the helper and nothing else: it gives no shell, and it \
               changes nothing.",
        accounts: &[
            Account {
                name: READ_ACCOUNT,
                home: READ_HOME,
                shell: "/bin/sh",
                password: Some("*"),
            },
            Account::service(CHECK_ACCOUNT),
        ],
        units: &[unit!("check")],
        calls: &[&["os_release"]],
    },
    Part {
        name: "read-files",
        title: "Read protected files",
        what: "Two accounts with no login, \"seawall-files\" and \"seawall-read-ssh\", and two \
               services. One gives out a closed list of files that only root can read, such as the \
               sudo rules, and /etc/shadow without the password hashes. The other one runs \
               \"sshd -T\" or reads the settings of the SSH server.",
        why: "The facts on passwords, sudo, the SSH server and other closed files need it. Without \
              it, each check that reads one of them fails.",
        rights: "CAP_DAC_READ_SEARCH for both services, and no other right. This right can read \
                 EVERY file on the server. It cannot change one.",
        risk: "A fault in one of the services could show the secrets of this server, such as the \
               password hashes and the private SSH host keys.",
        accounts: &[
            Account::service(FILES_ACCOUNT),
            Account::service(READ_SSH_ACCOUNT),
        ],
        units: &[unit!("files"), unit!("read-ssh")],
        calls: &[&["accounts"], &["sshd_option", "port"]],
    },
    Part {
        name: "read-firewall",
        title: "Read the firewall",
        what: "An account with no login, \"seawall-read-firewall\", and a service that runs one \
               command: \"nft list ruleset\", as text or as JSON.",
        why: "The facts on the firewall and on the ports that others can reach need it. Without it, \
              each check that reads one of them fails.",
        rights: "CAP_NET_ADMIN, and no other right. Linux has no right that can only read the \
                 firewall. This one can also change the firewall, the network addresses and the \
                 routes, and read the private keys of WireGuard.",
        risk: "A fault in the service or in nft could open the firewall, cut the server off from \
               the network, or show the keys of WireGuard.",
        accounts: &[Account::service(READ_FIREWALL_ACCOUNT)],
        units: &[unit!("read-firewall")],
        calls: &[&["firewall_input"]],
    },
    Part {
        name: "read-as-root",
        title: "Read as root",
        what: "A service that runs as root, with no account of its own. It reads what the system \
               gives only to root, such as some kernel settings, the audit rules, the state of \
               AppArmor, the settings of apt, the approver keys and the waiting fixes.",
        why: "Without it, these facts cannot be read, and each check that reads one of them fails. \
              \"seawall scope check\" cannot read the approver keys then.",
        rights: "Every right of root, with no limit. Only the service of part 1 can start it, and \
                 it answers a closed list of facts.",
        risk: "A fault in this service gives full control of the server.",
        accounts: &[],
        units: &[unit!("check-root")],
        calls: &[&["pending"]],
    },
];

/// One step of the install of a part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Folders of root with this group and this mode, the outer one first.
    Folders(&'static [&'static str], &'static str, u32),
    /// An account.
    Account(Account),
    /// The helper, after a comparison with its line of `SHA256SUMS`.
    Helper,
    /// The unit files. First, the start links of their sockets go away, because the link is the mark
    /// that the step after this one has ended.
    Units(&'static [Unit]),
    /// A reload of systemd. Then the sockets start again, and last they get their start links.
    Enable(&'static [Unit]),
    /// The key file.
    KeyFile,
}

impl Part {
    /// Whether this is the part that the others need.
    pub fn is_first(&self) -> bool {
        self.name == PARTS[0].name
    }

    /// The steps of the install, in order. The key file comes last, so nobody logs in to a half-made
    /// part.
    pub fn steps(&self) -> Vec<Step> {
        let mut steps = Vec::new();
        if self.is_first() {
            steps.push(Step::Folders(&[TARGET_DIR, LOGIN_DIR], "root", 0o755));
        }
        for account in self.accounts {
            steps.push(Step::Account(*account));
            if account.name == READ_ACCOUNT {
                steps.push(Step::Folders(&[READ_HOME, SSH_DIR], READ_ACCOUNT, 0o750));
            }
        }
        if self.is_first() {
            steps.push(Step::Helper);
        }
        steps.extend([Step::Units(self.units), Step::Enable(self.units)]);
        if self.is_first() {
            steps.push(Step::KeyFile);
        }
        steps
    }

    /// The folders in which the install of this part can leave a temporary file.
    pub fn written_folders(&self) -> &'static [&'static str] {
        if self.is_first() {
            &[UNITS_DIR, "/usr/local/sbin", SSH_DIR]
        } else {
            &[UNITS_DIR]
        }
    }
}

impl Step {
    /// What the step writes, makes or starts, one line each.
    pub fn list(&self) -> Vec<String> {
        match self {
            Self::Folders(folders, group, mode) => folders
                .iter()
                .map(|folder| format!("folder   {folder} (root:{group} {mode:04o})"))
                .collect(),
            Self::Account(account) => vec![format!(
                "account  {}, with a group of this name",
                account.name
            )],
            Self::Helper => vec![format!(
                "file     {HELPER_PATH} (root:root {HELPER_MODE:04o})"
            )],
            Self::Units(units) => units
                .iter()
                .flat_map(Unit::files)
                .map(|(name, _)| format!("file     {UNITS_DIR}/{name} (root:root {UNIT_MODE:04o})"))
                .collect(),
            Self::Enable(units) => units
                .iter()
                .map(|unit| {
                    let socket = unit.socket_file();
                    format!("service  {socket}, on now and at each start of the server")
                })
                .collect(),
            Self::KeyFile => vec![format!(
                "file     {KEY_FILE} (root:{READ_ACCOUNT} {KEY_FILE_MODE:04o})"
            )],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directive<'a>(unit: &'a str, name: &str) -> Option<&'a str> {
        unit.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
    }

    /// The person accepts what the text says, so a unit with another right must not pass. The parts also
    /// have the names and the sockets that the fact `parts` prints.
    #[test]
    fn the_text_matches_the_units() {
        for (part, (name, sockets)) in PARTS.iter().zip(protocol::tables::PARTS) {
            let units: Vec<&str> = part.units.iter().map(|unit| unit.name).collect();
            assert_eq!((part.name, units.as_slice()), (name, sockets));
            let mut rights = Vec::new();
            for unit in part.units {
                let user = directive(unit.service, "User");
                let ambient = directive(unit.service, "AmbientCapabilities");
                assert_eq!(ambient, directive(unit.service, "CapabilityBoundingSet"));
                match (user, ambient) {
                    (Some(user), Some(right)) => {
                        assert!(part.accounts.iter().any(|a| a.name == user), "{user}");
                        assert!(part.what.contains(&format!("\"{user}\"")), "{user}");
                        rights.extend(right.split(' ').filter(|right| !right.is_empty()));
                    }
                    (None, None) => {
                        assert!(part.rights.starts_with("Every right of root"), "{name}");
                        assert!(part.risk.contains("full control"), "{name}");
                        rights.push("root");
                    }
                    other => panic!("{name}: {other:?}"),
                }
            }
            rights.dedup();
            let named: Vec<&str> = part
                .rights
                .split([' ', ',', '.'])
                .filter(|word| word.starts_with("CAP_") || *word == "root")
                .collect();
            assert_eq!(named, rights, "{name}");
            assert_eq!(
                part.rights.starts_with("None."),
                rights.is_empty(),
                "{name}"
            );
        }
    }
}
