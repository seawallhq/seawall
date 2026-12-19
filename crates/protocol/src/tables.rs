//! The tables of the first slice that the helper holds, and the programs that the helper runs.

/// The accounts that `account_lock` may lock: the helper's closed account list.
pub const ACCOUNTS: [&str; 7] = ["admin", "debian", "guest", "pi", "test", "ubuntu", "user"];

/// The accounts that `account_lock` never locks, whatever a list says.
pub const NEVER_LOCKED: [&str; 3] = ["root", "seawall-read", "seawall-write"];

/// The values that `listening` prints.
pub const LISTENING_VALUES: [&str; 5] = [
    "not-listening",
    "local-only",
    "non-local firewall=allowed",
    "non-local firewall=restricted",
    "non-local firewall=blocked",
];

/// A program that the helper runs, by its absolute path. docs/designs/check_library.md, "The
/// Rust helper", "Code rules", lists them. The table holds the programs of both sides, read and
/// write. The paths are those of the packages of Debian 13 and Ubuntu 24.04, both merged-`/usr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Program {
    /// `/usr/sbin/sshd`, package `openssh-server`.
    Sshd,
    /// `/usr/bin/systemctl`, package `systemd`.
    Systemctl,
    /// `/usr/bin/ss`, package `iproute2`.
    Ss,
    /// `/usr/sbin/nft`, package `nftables`.
    Nft,
    /// `/usr/bin/passwd`, package `passwd`.
    Passwd,
    /// `/usr/bin/dpkg-query`, package `dpkg`.
    DpkgQuery,
    /// `/usr/bin/getent`, package `libc-bin`.
    Getent,
    /// `/usr/bin/systemd-run`, package `systemd`.
    SystemdRun,
    /// `/usr/sbin/usermod`, package `passwd`.
    Usermod,
    /// `/usr/bin/chage`, package `passwd`.
    Chage,
}

impl Program {
    /// Every program, in the order of the enum.
    pub const ALL: [Self; 10] = [
        Self::Sshd,
        Self::Systemctl,
        Self::Ss,
        Self::Nft,
        Self::Passwd,
        Self::DpkgQuery,
        Self::Getent,
        Self::SystemdRun,
        Self::Usermod,
        Self::Chage,
    ];

    /// The name of the program, as a reason line names it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Sshd => "sshd",
            Self::Systemctl => "systemctl",
            Self::Ss => "ss",
            Self::Nft => "nft",
            Self::Passwd => "passwd",
            Self::DpkgQuery => "dpkg-query",
            Self::Getent => "getent",
            Self::SystemdRun => "systemd-run",
            Self::Usermod => "usermod",
            Self::Chage => "chage",
        }
    }

    /// The absolute path that the helper runs.
    pub fn path(self) -> &'static str {
        match self {
            Self::Sshd => "/usr/sbin/sshd",
            Self::Systemctl => "/usr/bin/systemctl",
            Self::Ss => "/usr/bin/ss",
            Self::Nft => "/usr/sbin/nft",
            Self::Passwd => "/usr/bin/passwd",
            Self::DpkgQuery => "/usr/bin/dpkg-query",
            Self::Getent => "/usr/bin/getent",
            Self::SystemdRun => "/usr/bin/systemd-run",
            Self::Usermod => "/usr/sbin/usermod",
            Self::Chage => "/usr/bin/chage",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_paths_are_absolute_and_end_in_the_name() {
        for program in Program::ALL {
            let path = program.path();
            assert!(path.starts_with('/'), "{program:?}");
            assert!(!path.contains("//") && !path.ends_with('/'), "{program:?}");
            assert_eq!(path.rsplit('/').next(), Some(program.name()), "{program:?}");
        }
    }
}
