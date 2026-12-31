//! The tables that the helper holds, and the programs that the helper runs.
//!
//! The tables of the facts name what `inspect` can read: the configuration files and their keys
//! ([`CONFIG_FILES`], [`CONFIG_KEYS`]), the PAM services ([`PAM_SERVICES`]) and the module arguments
//! that it prints ([`PAM_ARGUMENTS`]), the boot parameters ([`CMDLINE_PARAMS`]), the login banners
//! ([`BANNERS`]) and the keys of APT ([`APT_KEYS`]).
//!
//! The table of a step type holds the names of the Fix column of
//! docs/designs/check_library_catalogue.md, and tests/tables_tests.rs keeps the two equal.
//! [`PATH_FILES`] and [`GLOB_PATTERNS`] hold the path behind each path id and the patterns behind
//! each glob id, which the facts `file_meta` and `glob_meta` read. The other values behind the
//! names, such as the mode of a path, come with the code that performs the step.
//!
//! A path here has a value for each family of distributions. One that differs comes from
//! [`crate::names`].

use crate::facts::Fact;
use crate::names::{self, ByFamily, both};
use crate::parse::apt_sources::source_format;
use crate::parse::sudoers::is_drop_in;
use crate::release::Family;

/// The accounts that `account_lock` may lock: the helper's closed account list.
pub const ACCOUNTS: [&str; 7] = ["admin", "debian", "guest", "pi", "test", "ubuntu", "user"];

/// The accounts that `account_lock` never locks, whatever a list says.
pub const NEVER_LOCKED: [&str; 8] = [
    "root",
    "seawall-read",
    "seawall-write",
    CHECK_ACCOUNT,
    FILES_ACCOUNT,
    READ_SSH_ACCOUNT,
    READ_FIREWALL_ACCOUNT,
    FIX_FIREWALL_ACCOUNT,
];

/// The accounts that `account_nologin` never changes, whatever their shell.
pub const NEVER_NOLOGIN: [&str; 11] = [
    "root",
    "sync",
    "shutdown",
    "halt",
    "seawall-read",
    "seawall-write",
    CHECK_ACCOUNT,
    FILES_ACCOUNT,
    READ_SSH_ACCOUNT,
    READ_FIREWALL_ACCOUNT,
    FIX_FIREWALL_ACCOUNT,
];

/// The account of the check service, which has no right that another account does not have.
pub const CHECK_ACCOUNT: &str = "seawall-check";

/// The account of the file reader.
pub const FILES_ACCOUNT: &str = "seawall-files";

/// The account of the SSH reader, which runs `sshd -T`.
pub const READ_SSH_ACCOUNT: &str = "seawall-read-ssh";

/// The account of the firewall reader, which runs `nft`.
pub const READ_FIREWALL_ACCOUNT: &str = "seawall-read-firewall";

/// The account of the firewall fix and of its undo.
pub const FIX_FIREWALL_ACCOUNT: &str = "seawall-fix-firewall";

/// The parts of Seawall on a target, in the order in which `parts` prints them, each with the names of its
/// sockets. The socket unit of a name is `seawall-<name>.socket`, and its service
/// `seawall-<name>@.service`. A person accepts each part on its own.
pub const PARTS: [(&str, &[&str]); 7] = [
    ("checks", &["check"]),
    ("read-files", &["files", "read-ssh"]),
    ("read-firewall", &["read-firewall"]),
    ("read-as-root", &["check-root"]),
    ("fix-ssh", &["fix-ssh", "guard-ssh"]),
    ("fix-account", &["fix-account"]),
    ("fix-firewall", &["fix-firewall", "guard-firewall"]),
];

/// The states of a part: every file of its sockets is there, some are, or none is.
pub const PART_STATES: [&str; 3] = ["installed", "partly", "absent"];

/// The folder of the units of a target that a person installs.
pub const UNITS_DIR: &str = "/etc/systemd/system";

/// The folder with a link for each socket that starts with the target. `systemctl enable` makes the link.
pub const WANTS_DIR: &str = "/etc/systemd/system/sockets.target.wants";

/// The facts that the check service does not read itself, but asks from the root service, beside the one
/// that [`needs_root`] adds. Without rights, some of them give a wrong value and no error. One is
/// `approver_keys`: a closed approvers file is valid, and it would read as an invalid one. `apt-config`
/// and `modprobe` leave out a closed file and end with 0. The kernel gives the AppArmor profiles only to
/// an account that can change them, and some files of `/proc/sys` only to the user id of root.
/// `grub.cfg` can hold a password, which the check service never gets. The kernel answers `auditctl` only
/// for root, and the unit of the check service changes the options of the mounts that it sees. The walk
/// of `scan` opens folders that only root can open.
pub const ROOT_FACTS: [Fact; 12] = [
    Fact::Apparmor,
    Fact::ApproverKeys,
    Fact::AptSetting,
    Fact::AuditRuleset,
    Fact::AuditStatus,
    Fact::GrubPassword,
    Fact::Kmod,
    Fact::Mount,
    Fact::Nonce,
    Fact::Pending,
    Fact::Scan,
    Fact::Sysctl,
];

/// Whether the root service reads the fact with these arguments: a fact of [`ROOT_FACTS`], or the
/// journal files. systemd closes the folder of a volatile journal in `/run`, which the file reader does
/// not see.
pub fn needs_root<T: AsRef<str>>(fact: Fact, arguments: &[T]) -> bool {
    let journal = || arguments.iter().any(|id| id.as_ref() == "journal_files");
    ROOT_FACTS.contains(&fact) || fact == Fact::GlobMeta && journal()
}

/// The folders whose entries the file reader describes, by the id that a request names. A closed
/// folder hides its names, so a check cannot tell an empty one from a full one without this. None is
/// below `/run`, which the reader does not see, and none holds the keys of a program.
pub const META_FOLDERS: [(&str, ByFamily<&str>); 33] = [
    ("aide_conf_d", names::AIDE_CONF_D),
    ("aide_lib", both("/var/lib/aide")),
    ("apt_sources_d", names::APT_SOURCES_D),
    ("audit", both("/etc/audit")),
    ("audit_logs", both("/var/log/audit")),
    ("audit_plugins_d", both("/etc/audit/plugins.d")),
    ("audit_rules_d", both("/etc/audit/rules.d")),
    ("bash_completion_d", both("/etc/bash_completion.d")),
    ("chrony_conf_d", names::CHRONY_CONF_D),
    ("chrony_sources_d", names::CHRONY_SOURCES_D),
    ("coredump_etc", both("/etc/systemd/coredump.conf.d")),
    ("coredump_lib", both("/usr/lib/systemd/coredump.conf.d")),
    (
        "coredump_local",
        both("/usr/local/lib/systemd/coredump.conf.d"),
    ),
    ("grub_d", both("/etc/default/grub.d")),
    (
        "journal_upload_etc",
        both("/etc/systemd/journal-upload.conf.d"),
    ),
    (
        "journal_upload_lib",
        both("/usr/lib/systemd/journal-upload.conf.d"),
    ),
    (
        "journal_upload_local",
        both("/usr/local/lib/systemd/journal-upload.conf.d"),
    ),
    ("journald_etc", both("/etc/systemd/journald.conf.d")),
    ("journald_lib", both("/usr/lib/systemd/journald.conf.d")),
    (
        "journald_local",
        both("/usr/local/lib/systemd/journald.conf.d"),
    ),
    ("limits_d", both("/etc/security/limits.d")),
    ("profile_d", both("/etc/profile.d")),
    ("pwquality_d", both("/etc/security/pwquality.conf.d")),
    ("rsyslog_d", both("/etc/rsyslog.d")),
    ("ssl_private", names::SSL_PRIVATE),
    ("sudoers_d", both("/etc/sudoers.d")),
    ("sysctl_etc", both("/etc/sysctl.d")),
    ("sysctl_lib", both("/usr/lib/sysctl.d")),
    ("sysctl_local", both("/usr/local/lib/sysctl.d")),
    ("sysctl_old_lib", both("/lib/sysctl.d")),
    ("timesyncd_etc", both("/etc/systemd/timesyncd.conf.d")),
    ("timesyncd_lib", both("/usr/lib/systemd/timesyncd.conf.d")),
    (
        "timesyncd_local",
        both("/usr/local/lib/systemd/timesyncd.conf.d"),
    ),
];

/// The one folder whose entries the SSH reader describes. It is not in [`META_FOLDERS`], because the file
/// reader gives every folder of that list and hides `/etc/ssh`.
pub const SSH_META_FOLDERS: [(&str, ByFamily<&str>); 1] = [("sshd_dropins", both(SSHD_DROP_INS))];

const SSHD_DROP_INS: &str = "/etc/ssh/sshd_config.d";

/// The folder behind an id of [`META_FOLDERS`] or [`SSH_META_FOLDERS`] on a system of this family.
pub fn meta_folder(
    folders: &[(&str, ByFamily<&'static str>)],
    id: &str,
    family: Option<Family>,
) -> Option<&'static str> {
    value_of(folders, id)?.get(family)
}

/// The id of a folder of [`META_FOLDERS`] or [`SSH_META_FOLDERS`] on a system of this family. A slash
/// at the end changes nothing.
pub fn meta_id(
    folders: &[(&'static str, ByFamily<&str>)],
    folder: &str,
    family: Option<Family>,
) -> Option<&'static str> {
    let folder = folder.strip_suffix('/').unwrap_or(folder);
    folders
        .iter()
        .find(|(_, path)| path.get(family) == Some(folder))
        .map(|(id, _)| *id)
}

/// The files that the file reader gives out by their whole path, beside the main files of
/// [`CONFIG_FILES`]. The files of `/root` are those that a login shell of root reads.
const READER_FILES: [ByFamily<&str>; 19] = [
    both("/etc/shadow"),
    both("/etc/sudoers"),
    both("/etc/environment"),
    both("/etc/shells"),
    both("/etc/profile"),
    names::SYSTEM_BASHRC,
    both("/etc/bash_completion"),
    names::APT_SOURCES,
    both("/etc/sysctl.conf"),
    both("/etc/issue"),
    both("/etc/issue.net"),
    both("/etc/motd"),
    both("/root/.bash_profile"),
    both("/root/.bash_login"),
    both("/root/.profile"),
    both("/root/.bashrc"),
    both("/root/.bash_aliases"),
    both("/root/.bash_completion"),
    both("/root/.config/bash_completion"),
];

/// Whether a path is one that the file reader never gives out, whatever a table says: it hides
/// `/etc/ssh`, and it does not see `/run`, so it would call a file there absent.
fn hidden_from_reader(path: &str) -> bool {
    path.starts_with("/etc/ssh/") || path.starts_with("/run/")
}

/// Whether the file reader gives out the file with this path on a system of this family. This is its
/// closed list, which holds no file that only the other family has. A name in a
/// folder has only ASCII letters, digits, `_`, `.` and `-`, and does not start with a dot. In
/// `/etc/sudoers.d`, it can also be any name that sudo reads there.
pub fn reader_gives(path: &str, family: Option<Family>) -> bool {
    if hidden_from_reader(path) {
        return false;
    }
    let is_main = |file: &ConfigFile| file.main.get(family).is_some_and(|m| m.contains(&path));
    if READER_FILES.iter().any(|f| f.get(family) == Some(path)) || CONFIG_FILES.iter().any(is_main)
    {
        return true;
    }
    let Some((folder, name)) = path.rsplit_once('/') else {
        return false;
    };
    let is = |known: ByFamily<&str>| known.get(family) == Some(folder);
    match folder {
        // The program ignores every other name.
        _ if is(names::APT_SOURCES_D) => source_format(name).is_some(),
        "/etc/sudoers.d" if is_drop_in(name) => true,
        _ if !is_plain_name(name) => false,
        "/etc/sudoers.d" | "/etc/pam.d" | "/usr/lib/pam.d" | "/etc/bash_completion.d" => true,
        _ if is(names::AIDE_CONF_D) => !name.contains('.'),
        _ if is(names::CHRONY_CONF_D) => name.ends_with(".conf"),
        _ if is(names::CHRONY_SOURCES_D) => name.ends_with(".sources"),
        "/etc/audit/plugins.d" => is_audit_plugin(name),
        "/etc/audit/rules.d" => name.ends_with(".rules"),
        "/etc/rsyslog.d"
        | "/etc/sysctl.d"
        | "/usr/lib/sysctl.d"
        | "/usr/local/lib/sysctl.d"
        | "/lib/sysctl.d" => name.ends_with(".conf"),
        "/etc/profile.d" => name.ends_with(".sh"),
        _ => {
            name.ends_with(".conf")
                && CONFIG_FILES
                    .iter()
                    .any(|file| file.drop_ins.contains(&folder))
        }
    }
}

/// Whether auditd reads the file with this name as the settings of a plugin. It skips a hidden file and
/// a name with two dots, such as the `.conf.dpkg-dist` of a package.
pub fn is_audit_plugin(name: &str) -> bool {
    !name.starts_with('.') && name.matches('.').count() < 2
}

/// Whether the name of a file has only ASCII letters, digits, `_`, `.` and `-`, and does not start with a
/// dot.
fn is_plain_name(name: &str) -> bool {
    let plain = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-');
    !name.is_empty() && !name.starts_with('.') && name.bytes().all(plain)
}

/// Whether the SSH reader gives out the file with this path. This is its closed list: the main file of
/// sshd and its drop-ins with a plain name. An `Include` can name any other file, and such a closed file
/// cannot be read.
pub fn ssh_reader_gives(path: &str) -> bool {
    let drop_in = path.strip_prefix(SSHD_DROP_INS);
    let name = drop_in.and_then(|rest| rest.strip_prefix('/'));
    path == "/etc/ssh/sshd_config"
        || name.is_some_and(|name| is_plain_name(name) && name.ends_with(".conf"))
}

/// A closed table of a step type: its entries, and the worst effect of each at the same place.
pub(crate) struct Table {
    /// The entries, each the words of the step with one space between them.
    pub(crate) names: &'static [&'static str],
    effects: &'static [&'static str],
}

impl Table {
    /// The worst that the entry can do on a machine that it does not fit. `None` for no entry.
    pub(crate) fn worst_effect(&self, entry: &str) -> Option<&'static str> {
        let at = self.names.iter().position(|name| *name == entry)?;
        self.effects.get(at).copied()
    }
}

/// Declares a closed table of a step type: the public list of its entries, and the [`Table`] that
/// also has their worst effects. Each entry needs a doc comment before it, which says the worst that
/// the entry can do on a machine that it does not fit. An entry without one does not compile.
///
/// The fix card prints the comment as it is, its lines joined. So write one sentence of plain words,
/// at most 25, without Markdown.
macro_rules! table {
    (
        $(#[doc = $about:literal])+
        $name:ident, $table:ident:
        $($(#[doc = $effect:literal])+ $entry:literal,)+
    ) => {
        $(#[doc = $about])+
        pub const $name: &[&str] = &[$($entry),+];

        pub(crate) const $table: Table = Table {
            names: $name,
            effects: &[$(concat!($($effect),+).trim_ascii()),+],
        };
    };
}

table! {
    /// The settings that `sshd_set` writes, table `sshd_settings`.
    SSHD_SETTINGS, SSHD_SETTINGS_TABLE:
    /// Tunnels through this server stop, so a person or program that reaches another service
    /// through SSH loses it.
    "allowtcpforwarding-no",
    /// A program that reads the output of an SSH login gets the text of /etc/issue.net too, and can
    /// fail on it.
    "banner-issue-net",
    /// A client that has none of the FIPS-approved ciphers, such as one that offers only ChaCha20,
    /// can no longer connect.
    "ciphers-fips",
    /// An old client that has only CBC ciphers can no longer connect.
    "ciphers-no-weak",
    /// A session whose client misses one check, such as on a bad network, closes, and the command
    /// that runs in it can end.
    "clientalivecountmax-1",
    /// A session whose client stops answering closes instead of waiting for the network to return,
    /// and the command that runs in it can end.
    "clientaliveinterval-300",
    /// A person or program that logs in with a Kerberos ticket and has no key can no longer log
    /// in.
    "gssapiauthentication-no",
    /// A program that logs in because the server trusts its machine can no longer log in.
    "hostbasedauthentication-no",
    /// A host-based login that depends on a user's .rhosts or .shosts file stops working.
    "ignorerhosts-yes",
    /// A client that has none of the FIPS-approved key exchanges, such as one that offers only
    /// Curve25519, can no longer connect.
    "kexalgorithms-fips",
    /// An old client that has only SHA-1 key exchanges can no longer connect.
    "kexalgorithms-no-weak",
    /// A login that takes longer than 60 seconds, such as one with a slow second factor, is cut
    /// off.
    "logingracetime-60",
    /// The SSH server writes more lines for each login, so a busy server fills a small log disk
    /// faster.
    "loglevel-verbose",
    /// A client that has none of the FIPS-approved message authentication codes can no longer
    /// connect.
    "macs-fips",
    /// An old client that has only MD5, SHA-1 or 64-bit message authentication codes can no longer
    /// connect.
    "macs-no-weak",
    /// A client that offers several keys before the right one is refused before it gets to it.
    "maxauthtries-4",
    /// A program that opens more than 10 sessions over one connection gets an error for each
    /// further one.
    "maxsessions-10",
    /// When many clients connect at once, such as a deployment tool, the server refuses some of
    /// their connections at random.
    "maxstartups-10-30-60",
    /// A person or program that logs in to an account with an empty password can no longer log in.
    "permitemptypasswords-no",
    /// A person or program can no longer log in as root, so a server with no other administrator
    /// account has no administrator over SSH.
    "permitrootlogin-no",
    /// A login that takes variables from ~/.ssh/environment or from its key's options runs without
    /// them, so its program can fail.
    "permituserenvironment-no",
    /// On a server that refuses key logins on purpose, every key in an authorized_keys file can log
    /// in again.
    "pubkeyauthentication-yes",
    /// The PAM account and session rules apply to each SSH login, so a wrong rule there refuses
    /// every login.
    "usepam-yes",
    /// A graphical program that a person starts over SSH no longer opens a window.
    "x11forwarding-no",
    /// An X client that reaches a forwarded display by the server's network address can no longer
    /// open it.
    "x11uselocalhost-yes",
}

table! {
    /// The kernel settings that `sysctl_set` writes, table `sysctl_settings`: the key, then its
    /// value.
    SYSCTL_SETTINGS, SYSCTL_SETTINGS_TABLE:
    /// A program that opens another user's named pipe in a sticky folder such as /tmp with the
    /// create flag fails.
    "fs.protected_fifos-1",
    /// A program that hard-links files that its user neither owns nor can write, such as a backup
    /// tool, fails.
    "fs.protected_hardlinks-1",
    /// A program that opens another user's file in a sticky folder such as /tmp with the create
    /// flag fails.
    "fs.protected_regular-2",
    /// A program that follows another user's symbolic link in a sticky folder such as /tmp fails.
    "fs.protected_symlinks-1",
    /// A setuid program that crashes leaves no core dump, so its fault is harder to find.
    "fs.suid_dumpable-0",
    /// A monitoring program that reads the kernel log without privileges can no longer read it.
    "kernel.dmesg_restrict-1",
    /// A profiler that an ordinary user runs can no longer name kernel functions.
    "kernel.kptr_restrict-1",
    /// An old program that needs fixed memory addresses can crash.
    "kernel.randomize_va_space-2",
    /// On a hung machine, the SysRq key only syncs, remounts read-only and reboots, so a person
    /// cannot end a process with it.
    "kernel.sysrq-176",
    /// A program that loads BPF programs without privileges stops working.
    "kernel.unprivileged_bpf_disabled-2",
    /// A debugger or crash reporter that attaches to a process that it did not start fails without
    /// root.
    "kernel.yama.ptrace_scope-1",
    /// BPF programs run slower, so a busy packet filter or load balancer that uses them can drop
    /// traffic.
    "net.core.bpf_jit_harden-2",
    /// A host that learns the way to a network from IPv4 redirects loses that network.
    "net.ipv4.conf.all.accept_redirects-0",
    /// A network tool or an old routing setup that depends on IPv4 source routing stops working.
    "net.ipv4.conf.all.accept_source_route-0",
    /// On a network that sends many packets with impossible addresses, the kernel log fills and
    /// hides other messages.
    "net.ipv4.conf.all.log_martians-1",
    /// A machine with several uplinks or asymmetric routes drops valid IPv4 packets, so some
    /// clients lose it.
    "net.ipv4.conf.all.rp_filter-1",
    /// A host that learns a better gateway from the redirects of its known gateways loses the
    /// networks behind it.
    "net.ipv4.conf.all.secure_redirects-0",
    /// A router no longer tells its neighbours of a shorter way, so their traffic passes through
    /// it and can overload it.
    "net.ipv4.conf.all.send_redirects-0",
    /// An interface that appears later ignores IPv4 redirects, so a network that is reached only
    /// through them is lost.
    "net.ipv4.conf.default.accept_redirects-0",
    /// An interface that appears later refuses source-routed IPv4 packets, so a tool that sends
    /// them there stops working.
    "net.ipv4.conf.default.accept_source_route-0",
    /// An interface that appears later, such as one of a container, can fill the kernel log with
    /// lines on impossible addresses.
    "net.ipv4.conf.default.log_martians-1",
    /// An interface that appears later, such as one of a VPN, drops valid IPv4 packets when its
    /// routes are asymmetric.
    "net.ipv4.conf.default.rp_filter-1",
    /// An interface that appears later ignores the redirects of its known gateways, so a network
    /// that is reached only through them is lost.
    "net.ipv4.conf.default.secure_redirects-0",
    /// On a router, an interface that appears later sends no redirects, so traffic with a shorter
    /// way still passes through the router.
    "net.ipv4.conf.default.send_redirects-0",
    /// A monitoring tool that finds machines by a broadcast ping no longer finds this one.
    "net.ipv4.icmp_echo_ignore_broadcasts-1",
    /// The kernel log no longer names a router that sends wrong ICMP errors, so that fault is
    /// harder to find.
    "net.ipv4.icmp_ignore_bogus_error_responses-1",
    /// IPv4 routing stops, so a router, a VPN gateway or a container host cuts off every machine
    /// and container behind it.
    "net.ipv4.ip_forward-0",
    /// While the queue of new connections is full, connections can lose TCP options such as window
    /// scaling and run slower.
    "net.ipv4.tcp_syncookies-1",
    /// A host that takes its IPv6 address or default route from router advertisements loses its
    /// IPv6 connection.
    "net.ipv6.conf.all.accept_ra-0",
    /// A host that learns the way to a network from IPv6 redirects loses that network.
    "net.ipv6.conf.all.accept_redirects-0",
    /// A network tool or a setup that depends on IPv6 routing headers stops working.
    "net.ipv6.conf.all.accept_source_route-0",
    /// IPv6 routing stops, so a router, a VPN gateway or a container host cuts off every machine
    /// and container behind it.
    "net.ipv6.conf.all.forwarding-0",
    /// An interface that appears later gets no IPv6 address or default route from router
    /// advertisements.
    "net.ipv6.conf.default.accept_ra-0",
    /// An interface that appears later ignores IPv6 redirects, so a network that is reached only
    /// through them is lost.
    "net.ipv6.conf.default.accept_redirects-0",
    /// An interface that appears later refuses IPv6 routing headers, so a tool that sends them
    /// there stops working.
    "net.ipv6.conf.default.accept_source_route-0",
}

table! {
    /// The settings that `config_set` writes, table `config_settings`. An entry is two words: the
    /// configuration file, then the key with its value.
    CONFIG_SETTINGS, CONFIG_SETTINGS_TABLE:
    /// Each audit log file grows to 32 MB, so the kept files can fill a small log disk.
    "auditd max_log_file-32",
    /// No audit log is ever deleted, so the logs fill the disk, and auditd can then stop logging or
    /// halt the machine.
    "auditd max_log_file_action-keep_logs",
    /// A program that crashes leaves no processed core dump, so its fault is harder to find.
    "coredump ProcessSizeMax-0",
    /// No core dump is stored, so a crash that happens once cannot be examined later.
    "coredump Storage-none",
    /// The system log gets the name of an unknown user, so a password typed as the user name can be
    /// read there.
    "faillock audit",
    /// A person who mistypes 5 times is locked out, and an attacker can lock an account by failing
    /// its logins on purpose.
    "faillock deny-5",
    /// An attacker who fails root's logins locks root out too, also at the console.
    "faillock even_deny_root",
    /// Failed logins count together over 15 minutes, so a person or program that fails now and
    /// then is locked out sooner.
    "faillock fail_interval-900",
    /// A locked account stays locked for 15 minutes, so an administrator who mistypes cannot log
    /// in during an outage.
    "faillock unlock_time-900",
    /// The journal uses more processor time for large entries, which a small busy machine can
    /// notice.
    "journald Compress-yes",
    /// Each journal entry goes to syslog too, so the logs take about twice the space and can fill
    /// a small disk.
    "journald ForwardToSyslog-yes",
    /// The journal is written to disk, so it takes space in /var and wears a small flash disk.
    "journald Storage-persistent",
    /// A program that a user runs leaves no core dump when it crashes, so its fault is harder to
    /// find.
    "limits core-0",
    /// A shared account that needs more than 10 sessions at once, such as one of a deployment
    /// tool, is refused the next login.
    "limits maxlogins-10",
    /// An older system that gets a copy of the new password hashes cannot check them, so those
    /// logins fail there.
    "login_defs ENCRYPT_METHOD-YESCRYPT",
    /// The password of an account made later expires after a year, so a program that logs in with
    /// it stops working.
    "login_defs PASS_MAX_DAYS-365",
    /// A user of an account made later cannot replace a password on the day it was set, also when
    /// it leaked.
    "login_defs PASS_MIN_DAYS-1",
    /// An account made later prints a warning in the last 7 days of its password, and a program
    /// that reads the login's output can fail.
    "login_defs PASS_WARN_AGE-7",
    /// New files are closed to other users, so a service that reads the files of another account,
    /// such as a web server, fails on them.
    "login_defs UMASK-027",
    /// A new password that holds a dictionary word is refused, so a script that sets one fails.
    "pwquality dictcheck-1",
    /// A new password too like the old one is refused, so a user who changes only a few characters
    /// cannot renew an expired password.
    "pwquality difok-8",
    /// Root cannot set a weak password either, so a script that sets a simple first password
    /// fails.
    "pwquality enforce_for_root",
    /// A weak password is refused where it only gave a warning before, so a script that sets one
    /// fails.
    "pwquality enforcing-1",
    /// A new password with more than 3 equal characters in a row is refused, so a generator that
    /// allows them fails at times.
    "pwquality maxrepeat-3",
    /// A new password with a sequence longer than 3 characters, such as 1234, is refused, so a
    /// script that sets one fails.
    "pwquality maxsequence-3",
    /// A new password without all 4 character classes is refused, a long passphrase of plain words
    /// too.
    "pwquality minclass-4",
    /// A new password that is too short is refused, so a program whose passwords have a fixed
    /// shorter length cannot set one.
    "pwquality minlen-14",
    /// A log reader outside the group of the log files can no longer read the new ones.
    "rsyslog FileCreateMode-0640",
    /// An account made later locks 45 days after its password expires, so a person who returns
    /// after a long absence cannot log in.
    "useradd_defaults INACTIVE-45",
}

table! {
    /// The settings that `sudo_default_set` writes, table `sudo_settings`.
    SUDO_SETTINGS, SUDO_SETTINGS_TABLE:
    /// Each sudo command adds to a log file of its own, which fills the disk when nothing rotates
    /// it.
    "logfile",
    /// A long script that runs sudo again after 15 minutes waits for a password that nobody types.
    "timestamp_timeout-15",
    /// A program that a script starts through sudo in the background can end when sudo ends.
    "use_pty",
}

table! {
    /// The files and folders that `file_restrict` narrows, table `paths`.
    PATHS, PATHS_TABLE:
    /// A log reader or an intrusion blocker outside the groups adm and root can no longer read the
    /// login log.
    "auth_log",
    /// A tool that reads the cloud-init log as an ordinary user, such as one that waits for the
    /// first boot, fails.
    "cloud_init_log",
    /// A program that reads the list of cron users as an ordinary user can no longer read it.
    "cron_allow",
    /// A user or monitoring program that lists /etc/cron.d without root can no longer see its jobs.
    "cron_d",
    /// A user or monitoring program that lists /etc/cron.daily without root can no longer see or
    /// start its scripts.
    "cron_daily",
    /// A user or monitoring program that lists /etc/cron.hourly without root can no longer see or
    /// start its scripts.
    "cron_hourly",
    /// A user or monitoring program that lists /etc/cron.monthly without root can no longer see or
    /// start its scripts.
    "cron_monthly",
    /// A user or monitoring program that lists /etc/cron.weekly without root can no longer see or
    /// start its scripts.
    "cron_weekly",
    /// A user or monitoring program that reads /etc/crontab without root can no longer read it.
    "crontab",
    /// A program that changes the group list as another user than root can no longer add or remove
    /// members.
    "group",
    /// A program that writes the backup of the group list as another user than root fails.
    "group_backup",
    /// A tool that reads the boot menu without root, such as one that shows the next kernel,
    /// fails.
    "grub_cfg",
    /// A program that reads group passwords outside the group shadow can no longer check them.
    "gshadow",
    /// A backup program outside the group shadow can no longer copy the backup of the group
    /// passwords.
    "gshadow_backup",
    /// A program that writes the machine's address into the local login banner as another user
    /// than root fails.
    "issue",
    /// A program that writes the network login banner as another user than root fails, and the
    /// banner goes out of date.
    "issue_net",
    /// A user who replaces or wraps the journal reader without root can no longer do so.
    "journalctl",
    /// A program that writes the message of the day as another user than root fails, and the
    /// message goes out of date.
    "motd",
    /// A program that reads old password hashes without root can no longer refuse a reused
    /// password.
    "opasswd",
    /// A program that changes the account list as another user than root can no longer add or
    /// change an account.
    "passwd",
    /// A program that writes the backup of the account list as another user than root fails.
    "passwd_backup",
    /// A service outside the group shadow that checks passwords against the file itself refuses
    /// every login.
    "shadow",
    /// A backup program outside the group shadow can no longer copy the backup of the password
    /// hashes.
    "shadow_backup",
    /// A program that adds a login shell to the list as another user than root fails.
    "shells",
    /// A monitoring or configuration tool that reads the SSH server's configuration without root
    /// fails.
    "sshd_config",
    /// A tool that reads or writes the sudo rules without root fails, so it no longer keeps them
    /// up to date.
    "sudoers",
    /// A log shipper outside the groups adm and root can no longer read the system log.
    "syslog_file",
    /// A service that makes its log file in /var/log under its own account can no longer do so, and
    /// can fail to start.
    "var_log",
    /// A log shipper that reads the audit folder as an ordinary user no longer reaches its files.
    "var_log_audit",
}

table! {
    /// The sets of files and folders that `glob_restrict` narrows, table `globs`.
    GLOBS, GLOBS_TABLE:
    /// A program that reads at.allow or at.deny as an ordinary user can no longer read them.
    "at_files",
    /// A tool that reads or writes the audit settings without root fails.
    "audit_conf",
    /// A log shipper that reads the audit logs through their group can no longer read them.
    "audit_logs",
    /// A user who replaces an audit tool without root can no longer do so.
    "audit_tools",
    /// A group that installs programs into a system program folder without root, such as staff in
    /// /usr/local/bin, can no longer do so.
    "bin_dirs",
    /// A program that writes to the journal folders as another user than root can no longer do so.
    "journal_dirs",
    /// A log reader outside the group systemd-journal can no longer read the journal files.
    "journal_files",
    /// A group that installs libraries into a system library folder without root can no longer do
    /// so.
    "lib_dirs",
    /// A program that reads or writes the login records outside the group utmp can fail, so its
    /// logins are missing from them.
    "login_records",
    /// A service that shares the SSH server's host keys and does not run as root can no longer
    /// read them, so it stops.
    "ssh_host_private_keys",
    /// A tool that writes the public host keys as another user than root can no longer renew them.
    "ssh_host_public_keys",
    /// A monitoring or configuration tool that reads the SSH drop-ins without root fails.
    "sshd_dropins",
    /// A service that reads its TLS key without root and without the key's group can no longer
    /// read it, and does not start again.
    "ssl_private",
    /// A tool that reads or writes the sudo drop-ins without root fails, so it no longer keeps
    /// them up to date.
    "sudoers_d",
}

table! {
    /// The kernel modules that `kmod_disable` blocks, table `modules`.
    MODULES, MODULES_TABLE:
    /// Every Bluetooth device of the machine stops working.
    "bluetooth",
    /// An old device image or initial RAM disk in the cramfs format can no longer be mounted.
    "cramfs",
    /// A program that sends media over the DCCP protocol can no longer connect.
    "dccp",
    /// Every FireWire device, such as an old disk or an audio interface, stops working.
    "firewire-core",
    /// A disk with a Veritas file system of an old Unix machine can no longer be read.
    "freevxfs",
    /// A disk with the old Mac OS file system can no longer be read.
    "hfs",
    /// A disk with the Mac OS Extended file system can no longer be read.
    "hfsplus",
    /// A device whose flash memory holds a JFFS2 file system can no longer mount it.
    "jffs2",
    /// Container engines that keep their images on overlay file systems can no longer start a
    /// container.
    "overlay",
    /// A database cluster that talks over the RDS protocol loses the connection between its nodes.
    "rds",
    /// A telephone or cluster service that uses the SCTP protocol can no longer connect.
    "sctp",
    /// Snap packages and live images can no longer be mounted, so the programs in them do not
    /// start.
    "squashfs",
    /// Cluster software that talks over the TIPC protocol loses the connection between its nodes.
    "tipc",
    /// DVDs, and the setup disk that some clouds attach at the first boot, can no longer be read.
    "udf",
    /// A USB disk, such as one that takes the backups, can no longer be used.
    "usb-storage",
}

table! {
    /// The services that `service_disable` stops and masks, table `units_disable`. An entry is a name
    /// of its own that stands for one or more units.
    UNITS_DISABLE, UNITS_DISABLE_TABLE:
    /// A program that crashes makes no crash report, so its fault is harder to find.
    "apport",
    /// Network folders that mount on first use, such as home folders, are no longer there.
    "autofs",
    /// Machines that find this server by its .local name, and printers found the same way, are no
    /// longer found.
    "avahi",
    /// Every Bluetooth device that is paired with the machine loses its connection.
    "bluetooth",
    /// When no other time daemon runs, the clock drifts until TLS certificates and Kerberos
    /// tickets are refused.
    "chrony",
    /// A person at the console can no longer reboot a hung machine with Ctrl-Alt-Delete.
    "ctrl-alt-del",
    /// Every printer that the server shares stops printing.
    "cups",
    /// Machines on the network get no address any more when they start or when their lease ends.
    "dhcp-server",
    /// Every machine that asks this server for names can no longer resolve them.
    "dns-server",
    /// The machines, virtual machines or containers that it serves lose name resolution and get no
    /// address.
    "dnsmasq",
    /// People and programs that exchange files with this server over FTP can no longer do so.
    "ftp-server",
    /// Every service that the super-server starts on demand stops at once.
    "inetd",
    /// Other machines can no longer send their journal here, so their entries are missing.
    "journal-remote",
    /// A kernel crash leaves no memory dump, so its cause cannot be found later.
    "kdump",
    /// Every machine and program that logs people in through this directory refuses them.
    "ldap-server",
    /// People can no longer read their mail on this server.
    "mail-imap",
    /// Every machine that mounts a folder of this server hangs or fails on it.
    "nfs-server",
    /// Every machine that takes its accounts from this server refuses their logins.
    "nis-server",
    /// NFS version 3 and NIS, on this server or towards it, stop working.
    "rpcbind",
    /// Backups and mirrors that copy from or to this server over the rsync protocol fail.
    "rsync-server",
    /// Every Windows share and shared printer of this server is gone.
    "samba",
    /// The monitoring system that reads this server over SNMP gets no values and can report it as
    /// down.
    "snmp",
    /// When no other time daemon runs, the clock drifts until TLS certificates and Kerberos
    /// tickets are refused.
    "systemd-timesyncd",
    /// A person or an old device that logs in over telnet can no longer log in.
    "telnet-server",
    /// Machines and network devices that boot or load their settings from this server no longer
    /// start.
    "tftp-server",
    /// Every machine that reaches the web through this proxy loses its web access.
    "web-proxy",
    /// Every web site and web application of this server goes down.
    "web-server",
    /// A person at the machine's own screen can no longer log in to a graphical desktop.
    "x-display-manager",
}

table! {
    /// The services that `service_enable` turns on, table `units_enable`. An entry is a name of its own
    /// that stands for a unit.
    UNITS_ENABLE, UNITS_ENABLE_TABLE:
    /// The daily check reads every watched file, so it can slow a server with slow disks.
    "aide-timer",
    /// Audit logs take disk space, and when the disk is full, auditd can stop logging or halt the
    /// machine as its settings say.
    "auditd",
    /// Jobs that a person stopped by stopping the scheduler run again, such as a backup that
    /// overwrites a newer one.
    "cron",
    /// Old log files are deleted as the rotation settings say, also those that a person still
    /// needed.
    "logrotate-timer",
    /// The logs are written a second time next to the journal, so they can fill a small disk.
    "rsyslog",
    /// A clock that is wrong jumps to the right time, which can upset a database or a running job.
    "systemd-timesyncd",
}

table! {
    /// The rule sets that `audit_rules_add` loads, table `audit_rulesets`.
    AUDIT_RULESETS, AUDIT_RULESETS_TABLE:
    /// A program that often tries files it may not open floods the audit log, which slows it and
    /// fills the disk.
    "access",
    /// A tool that rewrites the scheduled jobs often adds a record for each change to the audit
    /// log.
    "cron",
    /// Each file that a user deletes or renames adds a record, so a build or mail server slows
    /// down and fills the disk.
    "delete",
    /// A tool that rewrites the account files often adds a record for each change to the audit
    /// log.
    "identity",
    /// Each change to a journal file that the rules match adds a record, so a busy journal can
    /// fill the audit log.
    "journal",
    /// Each login adds records of the login files, so a server with many short logins fills the
    /// audit log faster.
    "logins",
    /// A tool that reloads AppArmor profiles often, such as a container engine, adds many records
    /// to the audit log.
    "mac-policy",
    /// A machine that loads and unloads kernel modules often adds a record for each to the audit
    /// log.
    "modules",
    /// A user session that mounts often, such as one that runs containers, adds many records to
    /// the audit log.
    "mounts",
    /// Each change of a mode, owner or attribute by a user adds a record, so unpacking a large
    /// archive slows down and fills the disk.
    "perm-mod",
    /// A script that calls the ACL or label tools for many files adds a record for each call.
    "perm-tools",
    /// A script that calls sudo or another privileged command in a loop adds a record for each
    /// call.
    "priv-standard",
    /// Each session adds records of the session files, so a server with many short sessions fills
    /// the audit log faster.
    "session",
    /// Each sudo command that writes the sudo log adds a record too, so a script that uses sudo
    /// often fills the audit log.
    "sudo-log",
    /// A configuration tool that rewrites the sudo rules at each run adds records each time.
    "sudoers",
    /// A tool that rewrites the host name or network files often adds a record for each change to
    /// the audit log.
    "system-locale",
    /// A time daemon that adjusts the clock often adds many records to the audit log.
    "time-change",
}

table! {
    /// The mount options that `mount_option_add` adds, table `mounts`. An entry is two words: the mount
    /// point, then the option. A pair that is not here is refused, such as `var noexec`, which stops the
    /// scripts of package installs.
    MOUNTS, MOUNTS_TABLE:
    /// A program that makes a device file in /dev/shm can no longer use it.
    "dev_shm nodev",
    /// A program that maps code from shared memory, such as some databases and language runtimes,
    /// fails.
    "dev_shm noexec",
    /// A setuid program that is started from /dev/shm runs without its rights.
    "dev_shm nosuid",
    /// A device file in a home folder, such as one in a user's chroot, no longer works.
    "home nodev",
    /// A setuid program in a home folder runs without its rights, so a tool that a user installed
    /// there can fail.
    "home nosuid",
    /// A build tool that makes a system image with device files in /tmp fails.
    "tmp nodev",
    /// A package install or an installer that runs a script from /tmp fails, sometimes weeks later
    /// at the next upgrade.
    "tmp noexec",
    /// A setuid program that is unpacked in /tmp and started there runs without its rights.
    "tmp nosuid",
    /// A chroot or container below /var that has its own device files can no longer use them.
    "var nodev",
    /// A setuid program in a chroot or container below /var, such as sudo in it, runs without its
    /// rights.
    "var nosuid",
    /// A service whose chroot keeps a device file below /var/log can no longer use it.
    "var_log nodev",
    /// A script that a person keeps and starts in /var/log no longer starts.
    "var_log noexec",
    /// A setuid program that is kept below /var/log runs without its rights.
    "var_log nosuid",
    /// A device file below /var/log/audit no longer works.
    "var_log_audit nodev",
    /// A script that a person keeps and starts in /var/log/audit no longer starts.
    "var_log_audit noexec",
    /// A setuid program that is kept below /var/log/audit runs without its rights.
    "var_log_audit nosuid",
    /// A build tool that makes a system image with device files in /var/tmp fails.
    "var_tmp nodev",
    /// A build or an installer that runs a program from /var/tmp, such as an initial RAM disk
    /// builder, fails.
    "var_tmp noexec",
    /// A setuid program that is unpacked in /var/tmp and started there runs without its rights.
    "var_tmp nosuid",
}

/// The rules of each entry of [`AUDIT_RULESETS`], sorted by the entry. The facts `audit_ruleset` and
/// `audit_ruleset_persisted` compare the rules of a server with them. A rule is a line as
/// `auditctl` takes it, with no key, because a comparison leaves the keys out. The paths are those
/// of a merged `/usr`. A server runs one of the two 64-bit architectures, so `b64` and `b32` stand
/// for its own.
pub const AUDIT_RULES: &[(&str, &[&str])] = &[
    (
        "access",
        &[
            "-a always,exit -F arch=b64 -S creat,open,openat,open_by_handle_at,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset",
            "-a always,exit -F arch=b32 -S creat,open,openat,open_by_handle_at,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset",
            "-a always,exit -F arch=b64 -S creat,open,openat,open_by_handle_at,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset",
            "-a always,exit -F arch=b32 -S creat,open,openat,open_by_handle_at,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset",
        ],
    ),
    (
        "cron",
        &["-w /etc/cron.d -p wa", "-w /var/spool/cron -p wa"],
    ),
    (
        "delete",
        &[
            "-a always,exit -F arch=b64 -S rename,renameat,rmdir,unlink,unlinkat -F auid>=1000 -F auid!=unset",
            "-a always,exit -F arch=b32 -S rename,renameat,rmdir,unlink,unlinkat -F auid>=1000 -F auid!=unset",
        ],
    ),
    (
        "identity",
        &[
            "-w /etc/group -p wa",
            "-w /etc/passwd -p wa",
            "-w /etc/gshadow -p wa",
            "-w /etc/shadow -p wa",
            "-w /etc/security/opasswd -p wa",
            "-w /etc/nsswitch.conf -p wa",
            "-w /etc/pam.conf -p wa",
            "-w /etc/pam.d -p wa",
        ],
    ),
    ("journal", &["-w /var/log/journal -p wa"]),
    (
        "logins",
        &[
            "-w /var/log/faillog -p wa",
            "-w /var/log/lastlog -p wa",
            "-w /var/run/faillock -p wa",
        ],
    ),
    (
        "mac-policy",
        &["-w /etc/apparmor -p wa", "-w /etc/apparmor.d -p wa"],
    ),
    (
        "modules",
        &[
            "-a always,exit -F arch=b64 -S init_module,finit_module,delete_module,create_module,query_module -F auid>=1000 -F auid!=unset",
            "-a always,exit -F arch=b32 -S init_module,finit_module,delete_module -F auid>=1000 -F auid!=unset",
            "-w /usr/bin/kmod -p x",
            "-w /usr/sbin/modprobe -p x",
        ],
    ),
    (
        "mounts",
        &[
            "-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset",
            "-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=unset",
        ],
    ),
    (
        "perm-mod",
        &[
            "-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset",
            "-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset",
            "-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset",
            "-a always,exit -F arch=b32 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset",
            "-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset",
            "-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset",
            "-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid=0",
            "-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid=0",
        ],
    ),
    (
        "perm-tools",
        &[
            "-a always,exit -F path=/usr/bin/chacl -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/bin/chcon -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/bin/setfacl -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/sbin/usermod -F perm=x -F auid>=1000 -F auid!=unset",
        ],
    ),
    (
        "priv-standard",
        &[
            "-w /usr/sbin/fdisk -p x",
            "-a always,exit -F path=/usr/sbin/apparmor_parser -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/bin/chage -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/bin/chfn -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/bin/chsh -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/bin/crontab -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/bin/gpasswd -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/bin/mount -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/bin/newgrp -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/sbin/pam_timestamp_check -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/bin/passwd -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/bin/ssh-agent -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/lib/openssh/ssh-keysign -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/bin/su -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/bin/sudo -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/bin/sudoedit -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/bin/umount -F perm=x -F auid>=1000 -F auid!=unset",
            "-a always,exit -F path=/usr/sbin/unix_update -F perm=x -F auid>=1000 -F auid!=unset",
        ],
    ),
    (
        "session",
        &[
            "-w /var/run/utmp -p wa",
            "-w /var/log/wtmp -p wa",
            "-w /var/log/btmp -p wa",
        ],
    ),
    ("sudo-log", &["-w /var/log/sudo.log -p wa"]),
    (
        "sudoers",
        &["-w /etc/sudoers -p wa", "-w /etc/sudoers.d -p wa"],
    ),
    (
        "system-locale",
        &[
            "-a always,exit -F arch=b64 -S sethostname,setdomainname",
            "-a always,exit -F arch=b32 -S sethostname,setdomainname",
            "-w /etc/issue -p wa",
            "-w /etc/issue.net -p wa",
            "-w /etc/hosts -p wa",
            "-w /etc/networks -p wa",
            "-w /etc/network -p wa",
            "-w /etc/netplan -p wa",
        ],
    ),
    (
        "time-change",
        &[
            "-a always,exit -F arch=b64 -S adjtimex,settimeofday",
            "-a always,exit -F arch=b32 -S adjtimex,settimeofday",
            "-a always,exit -F arch=b64 -S clock_settime -F a0=0x0",
            "-a always,exit -F arch=b32 -S clock_settime -F a0=0x0",
            "-w /etc/localtime -p wa",
        ],
    ),
];

/// The paths of [`AUDIT_RULES`] that are folders. Every other path there is a file.
pub const AUDIT_FOLDERS: &[&str] = &[
    "/etc/apparmor",
    "/etc/apparmor.d",
    "/etc/cron.d",
    "/etc/netplan",
    "/etc/network",
    "/etc/pam.d",
    "/etc/sudoers.d",
    "/var/log/journal",
    "/var/run/faillock",
    "/var/spool/cron",
];

/// The rules of an entry of [`AUDIT_RULESETS`].
pub fn audit_rules_of(ruleset: &str) -> Option<&'static [&'static str]> {
    value_of(AUDIT_RULES, ruleset)
}

/// The folder behind each mount id that the facts `mount` and `mount_persisted` take, sorted by id.
/// The ids are the first words of [`MOUNTS`].
pub const MOUNT_POINTS: &[(&str, &str)] = &[
    ("dev_shm", "/dev/shm"),
    ("home", "/home"),
    ("tmp", "/tmp"),
    ("var", "/var"),
    ("var_log", "/var/log"),
    ("var_log_audit", "/var/log/audit"),
    ("var_tmp", "/var/tmp"),
];

/// The folder of a mount id of [`MOUNT_POINTS`].
pub fn mount_point_of(id: &str) -> Option<&'static str> {
    value_of(MOUNT_POINTS, id)
}

/// The path behind each path id, the table `paths` of the fact `file_meta`, sorted by id. It holds
/// each entry of [`PATHS`], and `aide_db`, `at_allow`, `hosts_equiv`, `sendmail` and `shosts_equiv`, which
/// a check reads and no step changes.
pub const PATH_FILES: &[(&str, ByFamily<&str>)] = &[
    ("aide_db", names::AIDE_DB),
    ("at_allow", both("/etc/at.allow")),
    ("auth_log", names::AUTH_LOG),
    ("cloud_init_log", both("/var/log/cloud-init.log")),
    ("cron_allow", both("/etc/cron.allow")),
    ("cron_d", both("/etc/cron.d")),
    ("cron_daily", both("/etc/cron.daily")),
    ("cron_hourly", both("/etc/cron.hourly")),
    ("cron_monthly", both("/etc/cron.monthly")),
    ("cron_weekly", both("/etc/cron.weekly")),
    ("crontab", both("/etc/crontab")),
    ("group", both("/etc/group")),
    ("group_backup", both("/etc/group-")),
    ("grub_cfg", names::GRUB_CFG),
    ("gshadow", both("/etc/gshadow")),
    ("gshadow_backup", both("/etc/gshadow-")),
    ("hosts_equiv", both("/etc/hosts.equiv")),
    ("issue", both("/etc/issue")),
    ("issue_net", both("/etc/issue.net")),
    ("journalctl", both("/usr/bin/journalctl")),
    ("motd", both("/etc/motd")),
    ("opasswd", both("/etc/security/opasswd")),
    ("passwd", both("/etc/passwd")),
    ("passwd_backup", both("/etc/passwd-")),
    // The program that auditd sends its mail with.
    ("sendmail", both("/usr/lib/sendmail")),
    ("shadow", both("/etc/shadow")),
    ("shadow_backup", both("/etc/shadow-")),
    ("shells", both("/etc/shells")),
    ("shosts_equiv", both("/etc/ssh/shosts.equiv")),
    ("sshd_config", both("/etc/ssh/sshd_config")),
    ("sudoers", both("/etc/sudoers")),
    ("syslog_file", names::SYSLOG_FILE),
    ("var_log", both("/var/log")),
    ("var_log_audit", both("/var/log/audit")),
];

/// The absolute path of a path id of [`PATH_FILES`] on a system of this family.
pub fn path_of(id: &str, family: Option<Family>) -> Option<&'static str> {
    value_of(PATH_FILES, id)?.get(family)
}

/// The patterns behind each glob id, the table `globs` of the fact `glob_meta`, sorted by id. A
/// pattern with no `*` names one path. `*` does not match a name that starts with `.`.
pub const GLOB_PATTERNS: &[(&str, ByFamily<&[&str]>)] = &[
    ("at_files", both(&["/etc/at.allow", "/etc/at.deny"])),
    (
        "audit_conf",
        both(&[
            "/etc/audit",
            "/etc/audit/*",
            "/etc/audit/plugins.d/*",
            "/etc/audit/rules.d/*",
        ]),
    ),
    ("audit_logs", both(&["/var/log/audit/*"])),
    (
        "audit_tools",
        both(&[
            "/sbin/auditctl",
            "/sbin/aureport",
            "/sbin/ausearch",
            "/sbin/autrace",
            "/sbin/auditd",
            "/sbin/augenrules",
            "/sbin/audisp-af_unix",
            "/sbin/audisp-filter",
            "/sbin/audisp-remote",
            "/sbin/audisp-syslog",
            "/sbin/audispd-zos-remote",
        ]),
    ),
    (
        "bin_dirs",
        both(&[
            "/bin",
            "/sbin",
            "/usr/bin",
            "/usr/sbin",
            "/usr/local/bin",
            "/usr/local/sbin",
        ]),
    ),
    (
        "journal_dirs",
        both(&[
            "/var/log/journal",
            "/var/log/journal/*",
            "/run/log/journal",
            "/run/log/journal/*",
        ]),
    ),
    (
        "journal_files",
        both(&["/var/log/journal/*/*", "/run/log/journal/*/*"]),
    ),
    (
        "lib_dirs",
        both(&["/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib"]),
    ),
    (
        "login_records",
        both(&[
            "/var/log/wtmp",
            "/var/log/btmp",
            "/var/log/lastlog",
            "/var/log/lastlog2.db",
            "/run/utmp",
        ]),
    ),
    ("ssh_host_private_keys", both(&["/etc/ssh/ssh_host_*_key"])),
    (
        "ssh_host_public_keys",
        both(&["/etc/ssh/ssh_host_*_key.pub"]),
    ),
    // Only the names that the Include line of the stock sshd_config reads.
    ("sshd_dropins", both(&["/etc/ssh/sshd_config.d/*.conf"])),
    ("ssl_private", names::SSL_PRIVATE_FILES),
    ("sudoers_d", both(&["/etc/sudoers.d/*"])),
];

/// The patterns of a glob id of [`GLOB_PATTERNS`] on a system of this family.
pub fn patterns_of(id: &str, family: Option<Family>) -> Option<&'static [&'static str]> {
    value_of(GLOB_PATTERNS, id)?.get(family)
}

fn value_of<T: Copy>(table: &[(&str, T)], id: &str) -> Option<T> {
    table.iter().find(|(key, _)| *key == id).map(|(_, v)| *v)
}

/// How `config_value` reads a configuration file: the syntax of the program that owns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigParser {
    /// `/etc/login.defs`: `KEY value`, the last line wins.
    LoginDefs,
    /// `/etc/default/useradd`: `KEY=value`, the last line wins.
    UseraddDefaults,
    /// `pwquality.conf`: `key = value`. The main file is read after its drop-ins.
    Pwquality,
    /// `faillock.conf`: `key = value`.
    Faillock,
    /// A file with sections, read as `systemd-analyze cat-config` reads it.
    Systemd {
        /// The section that holds the keys.
        section: &'static str,
    },
    /// `chrony.conf` with the files that it includes.
    Chrony,
    /// `auditd.conf`: `key = value`.
    Auditd,
    /// `rsyslog.conf` with the files that it includes.
    Rsyslog,
    /// `ssh_config` with the files that it includes. The first value wins.
    SshClient,
    /// `aide.conf` with the files that it includes.
    Aide,
    /// No fact reads a key of this file. The fact `limits` reads the limits files.
    NoKey,
}

/// A configuration file of [`CONFIG_FILES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigFile {
    /// The file id: the first argument word of `config_value`.
    pub id: &'static str,
    /// The paths of the main file. The first one that exists is read.
    pub main: ByFamily<&'static [&'static str]>,
    /// The folders whose `*.conf` files are read with the main file. Of two files with one name,
    /// the one in the first folder counts.
    pub drop_ins: &'static [&'static str],
    /// The syntax of the file.
    pub parser: ConfigParser,
}

/// A file of systemd: the main file and its drop-in folders, in the four folders that systemd
/// searches, in its order.
macro_rules! systemd_file {
    ($id:literal, $name:literal, $section:literal) => {
        ConfigFile {
            id: $id,
            main: both(&[
                concat!("/etc/systemd/", $name),
                concat!("/run/systemd/", $name),
                concat!("/usr/local/lib/systemd/", $name),
                concat!("/usr/lib/systemd/", $name),
            ]),
            drop_ins: &[
                concat!("/etc/systemd/", $name, ".d"),
                concat!("/run/systemd/", $name, ".d"),
                concat!("/usr/local/lib/systemd/", $name, ".d"),
                concat!("/usr/lib/systemd/", $name, ".d"),
            ],
            parser: ConfigParser::Systemd { section: $section },
        }
    };
}

/// The configuration files that the helper reads, table `config_files`.
pub const CONFIG_FILES: [ConfigFile; 15] = [
    ConfigFile {
        id: "login_defs",
        main: both(&["/etc/login.defs"]),
        drop_ins: &[],
        parser: ConfigParser::LoginDefs,
    },
    ConfigFile {
        id: "useradd_defaults",
        main: both(&["/etc/default/useradd"]),
        drop_ins: &[],
        parser: ConfigParser::UseraddDefaults,
    },
    ConfigFile {
        id: "pwquality",
        main: both(&["/etc/security/pwquality.conf"]),
        drop_ins: &["/etc/security/pwquality.conf.d"],
        parser: ConfigParser::Pwquality,
    },
    ConfigFile {
        id: "faillock",
        main: both(&["/etc/security/faillock.conf"]),
        drop_ins: &[],
        parser: ConfigParser::Faillock,
    },
    systemd_file!("journald", "journald.conf", "Journal"),
    systemd_file!("coredump", "coredump.conf", "Coredump"),
    systemd_file!("timesyncd", "timesyncd.conf", "Time"),
    ConfigFile {
        id: "chrony",
        main: names::CHRONY_CONF,
        drop_ins: &[],
        parser: ConfigParser::Chrony,
    },
    ConfigFile {
        id: "auditd",
        main: both(&["/etc/audit/auditd.conf"]),
        drop_ins: &[],
        parser: ConfigParser::Auditd,
    },
    ConfigFile {
        id: "rsyslog",
        main: both(&["/etc/rsyslog.conf"]),
        drop_ins: &[],
        parser: ConfigParser::Rsyslog,
    },
    ConfigFile {
        id: "grub_defaults",
        main: both(&["/etc/default/grub"]),
        drop_ins: &["/etc/default/grub.d"],
        parser: ConfigParser::NoKey,
    },
    ConfigFile {
        id: "limits",
        main: both(&["/etc/security/limits.conf"]),
        drop_ins: &["/etc/security/limits.d"],
        parser: ConfigParser::NoKey,
    },
    ConfigFile {
        id: "ssh_client",
        main: both(&["/etc/ssh/ssh_config"]),
        drop_ins: &[],
        parser: ConfigParser::SshClient,
    },
    ConfigFile {
        id: "aide",
        main: names::AIDE_CONF,
        drop_ins: &[],
        parser: ConfigParser::Aide,
    },
    systemd_file!("journal_upload", "journal-upload.conf", "Upload"),
];

/// The keys that `config_value` can read, table `config_keys`: the file id, then the key. A key
/// that can hold a secret is never in it. The `input_` keys and `action_forward` of `rsyslog`
/// and `/usr/sbin/auditctl` name something that is `present` in the file or not.
pub const CONFIG_KEYS: [(&str, &str); 56] = [
    ("login_defs", "ENCRYPT_METHOD"),
    ("login_defs", "PASS_MAX_DAYS"),
    ("login_defs", "PASS_MIN_DAYS"),
    ("login_defs", "PASS_WARN_AGE"),
    ("login_defs", "UMASK"),
    ("useradd_defaults", "INACTIVE"),
    ("pwquality", "minlen"),
    ("pwquality", "minclass"),
    ("pwquality", "dcredit"),
    ("pwquality", "ucredit"),
    ("pwquality", "lcredit"),
    ("pwquality", "ocredit"),
    ("pwquality", "dictcheck"),
    ("pwquality", "difok"),
    ("pwquality", "enforcing"),
    ("pwquality", "maxrepeat"),
    ("pwquality", "maxsequence"),
    ("pwquality", "enforce_for_root"),
    ("faillock", "deny"),
    ("faillock", "audit"),
    ("faillock", "fail_interval"),
    ("faillock", "even_deny_root"),
    ("faillock", "unlock_time"),
    ("journald", "Storage"),
    ("journald", "Compress"),
    ("journald", "ForwardToSyslog"),
    ("coredump", "Storage"),
    ("timesyncd", "NTP"),
    ("chrony", "server"),
    ("chrony", "user"),
    ("chrony", "maxpoll"),
    ("auditd", "admin_space_left"),
    ("auditd", "admin_space_left_action"),
    ("auditd", "disk_error_action"),
    ("auditd", "disk_full_action"),
    ("auditd", "local_events"),
    ("auditd", "log_file"),
    ("auditd", "max_log_file"),
    ("auditd", "max_log_file_action"),
    ("auditd", "num_logs"),
    ("auditd", "space_left"),
    ("auditd", "space_left_action"),
    ("auditd", "write_logs"),
    ("rsyslog", "$FileCreateMode"),
    ("rsyslog", "input_imtcp"),
    ("rsyslog", "input_imudp"),
    ("rsyslog", "input_imptcp"),
    ("rsyslog", "input_imrelp"),
    ("rsyslog", "input_imgssapi"),
    ("rsyslog", "input_imdtls"),
    ("rsyslog", "input_imczmq"),
    ("rsyslog", "action_forward"),
    ("ssh_client", "Ciphers"),
    ("ssh_client", "MACs"),
    ("aide", "/usr/sbin/auditctl"),
    ("journal_upload", "URL"),
];

/// The configuration file of this id, if there is one.
pub fn config_file(id: &str) -> Option<&'static ConfigFile> {
    CONFIG_FILES.iter().find(|f| f.id == id)
}

/// The PAM services whose stack `pam_stack` reads, table `pam_services`: the argument, and the names
/// of the services with that work on a system.
pub const PAM_SERVICES: [(&str, ByFamily<&[&str]>); 4] = [
    ("common-auth", names::PAM_AUTH),
    ("common-password", names::PAM_PASSWORD),
    ("login", both(&["login"])),
    ("su", both(&["su"])),
];

/// Whether a system of this family has the service of an argument of [`PAM_SERVICES`] under that name.
/// `pam_stack` reads no service of another name in its place.
pub fn has_pam_service(name: &str, family: Option<Family>) -> bool {
    let services = value_of(&PAM_SERVICES, name).and_then(|services| services.get(family));
    services.is_some_and(|services| services.contains(&name))
}

/// The form in which `pam_stack` prints a listed argument of a PAM module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PamArgument {
    /// The name alone.
    Flag,
    /// `name=value`, the value a whole number with an optional leading `-`.
    Number,
    /// `name=value`, the value a group name: `^[a-z_][a-z0-9_-]{0,31}$`.
    Group,
}

/// The arguments of PAM modules that `pam_stack` prints. An argument is free text and can hold a
/// password, so any other argument, and a listed one in another form, is blanked with its name. The
/// parser prints a hash word of `pam_unix.so`, and a number of `pam_unix.so` and `pam_faillock.so`, as
/// the module reads it.
pub const PAM_ARGUMENTS: [(&str, PamArgument); 39] = [
    ("nullok", PamArgument::Flag),
    ("yescrypt", PamArgument::Flag),
    ("gost_yescrypt", PamArgument::Flag),
    ("blowfish", PamArgument::Flag),
    ("sha512", PamArgument::Flag),
    ("sha256", PamArgument::Flag),
    ("md5", PamArgument::Flag),
    ("bigcrypt", PamArgument::Flag),
    ("des", PamArgument::Flag),
    ("obscure", PamArgument::Flag),
    ("shadow", PamArgument::Flag),
    ("use_authtok", PamArgument::Flag),
    ("try_first_pass", PamArgument::Flag),
    ("use_first_pass", PamArgument::Flag),
    ("use_uid", PamArgument::Flag),
    ("enforce_for_root", PamArgument::Flag),
    ("showfailed", PamArgument::Flag),
    ("preauth", PamArgument::Flag),
    ("authfail", PamArgument::Flag),
    ("authsucc", PamArgument::Flag),
    ("audit", PamArgument::Flag),
    ("silent", PamArgument::Flag),
    ("even_deny_root", PamArgument::Flag),
    ("deny", PamArgument::Flag),
    ("remember", PamArgument::Number),
    ("delay", PamArgument::Number),
    ("deny", PamArgument::Number),
    ("unlock_time", PamArgument::Number),
    ("fail_interval", PamArgument::Number),
    ("minlen", PamArgument::Number),
    ("minclass", PamArgument::Number),
    ("difok", PamArgument::Number),
    ("retry", PamArgument::Number),
    ("rounds", PamArgument::Number),
    ("dcredit", PamArgument::Number),
    ("ucredit", PamArgument::Number),
    ("lcredit", PamArgument::Number),
    ("ocredit", PamArgument::Number),
    ("group", PamArgument::Group),
];

/// The boot parameters that `kernel_cmdline` reads, table `cmdline_params`. A parameter that can
/// hold a secret is never in it.
pub const CMDLINE_PARAMS: [&str; 4] = ["apparmor", "audit", "audit_backlog_limit", "security"];

/// The files that `banner` reads, table `banners`: the banner id, then its path.
pub const BANNERS: [(&str, &str); 3] = [
    ("issue", "/etc/issue"),
    ("issue_net", "/etc/issue.net"),
    ("motd", "/etc/motd"),
];

/// How APT reads the value of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AptValue {
    /// As a yes or a no. `apt_setting` prints `true` or `false`.
    YesNo,
    /// As a whole number, by a script of APT and not by APT itself. `apt_setting` prints it without
    /// leading zeros. It prints a word of letters as it is, because the script reads it as not 0.
    Number,
    /// As a text or a number. `apt_setting` prints it as it is.
    Text,
}

/// The keys that `apt_setting` reads, table `apt_keys`. A key that can hold a secret is never in
/// it.
pub const APT_KEYS: [(&str, AptValue); 5] = [
    ("APT::Get::AllowUnauthenticated", AptValue::YesNo),
    ("APT::Periodic::Enable", AptValue::Number),
    ("APT::Periodic::Unattended-Upgrade", AptValue::Text),
    ("Acquire::AllowInsecureRepositories", AptValue::YesNo),
    (
        "Unattended-Upgrade::Remove-Unused-Dependencies",
        AptValue::YesNo,
    ),
];

/// The values that `listening` prints.
pub const LISTENING_VALUES: [&str; 5] = [
    "not-listening",
    "local-only",
    "non-local firewall=allowed",
    "non-local firewall=restricted",
    "non-local firewall=blocked",
];

/// The settings whose value `sudo_defaults` prints, because a check reads it. Every other setting
/// with a value prints `set`: `env_keep`, `passprompt` and others are free text that can hold a
/// secret.
pub const SUDO_DEFAULT_VALUES: [&str; 2] = ["logfile", "timestamp_timeout"];

/// A program that the helper runs, by its absolute path. docs/designs/check_library.md, "The
/// Rust helper", "Code rules", lists them. The table holds the programs of both sides, read and
/// write. The paths are those of the packages. `systemctl`, `ss` and `findmnt` are named in `/bin`, and
/// `modprobe` and `auditctl` in `/sbin`: a system whose `/usr` is not merged, such as an upgraded
/// Debian 11, has them only there, and on a merged one these folders are links into `/usr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Program {
    /// `/usr/sbin/sshd`, package `openssh-server`.
    Sshd,
    /// `/bin/systemctl`, package `systemd`.
    Systemctl,
    /// `/bin/ss`, package `iproute2`. The Red Hat family has it in `/usr/sbin`.
    Ss,
    /// `/usr/sbin/nft`, package `nftables`.
    Nft,
    /// `/usr/bin/passwd`, package `passwd`.
    Passwd,
    /// `/usr/bin/dpkg-query`, package `dpkg`. The Red Hat family has none.
    DpkgQuery,
    /// `/usr/bin/getent`, package `libc-bin`.
    Getent,
    /// `/usr/bin/systemd-run`, package `systemd`.
    SystemdRun,
    /// `/usr/sbin/usermod`, package `passwd`.
    Usermod,
    /// `/usr/bin/chage`, package `passwd`.
    Chage,
    /// `/usr/bin/cvtsudoers`, package `sudo`.
    Cvtsudoers,
    /// `/sbin/modprobe`, package `kmod`.
    Modprobe,
    /// `/usr/sbin/aa-status`, package `apparmor`. The Red Hat family has none.
    AaStatus,
    /// `/usr/bin/apt-config`, package `apt`. The Red Hat family has none.
    AptConfig,
    /// `/sbin/auditctl`, package `auditd`.
    Auditctl,
    /// `/bin/findmnt`, package `util-linux`.
    Findmnt,
    /// `/usr/bin/timedatectl`, package `systemd`.
    Timedatectl,
    /// `/usr/bin/dpkg`, package `dpkg`. The Red Hat family has none.
    Dpkg,
    /// `/usr/bin/ionice`, package `util-linux`.
    Ionice,
}

impl Program {
    /// Every program, in the order of the enum.
    pub const ALL: [Self; 19] = [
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
        Self::Cvtsudoers,
        Self::Modprobe,
        Self::AaStatus,
        Self::AptConfig,
        Self::Auditctl,
        Self::Findmnt,
        Self::Timedatectl,
        Self::Dpkg,
        Self::Ionice,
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
            Self::Cvtsudoers => "cvtsudoers",
            Self::Modprobe => "modprobe",
            Self::AaStatus => "aa-status",
            Self::AptConfig => "apt-config",
            Self::Auditctl => "auditctl",
            Self::Findmnt => "findmnt",
            Self::Timedatectl => "timedatectl",
            Self::Dpkg => "dpkg",
            Self::Ionice => "ionice",
        }
    }

    /// The absolute path that the helper runs, for each family.
    pub fn path(self) -> ByFamily<&'static str> {
        match self {
            Self::Sshd => both("/usr/sbin/sshd"),
            Self::Systemctl => both("/bin/systemctl"),
            Self::Ss => names::SS,
            Self::Nft => both("/usr/sbin/nft"),
            Self::Passwd => both("/usr/bin/passwd"),
            Self::DpkgQuery => names::DPKG_QUERY,
            Self::Getent => both("/usr/bin/getent"),
            Self::SystemdRun => both("/usr/bin/systemd-run"),
            Self::Usermod => both("/usr/sbin/usermod"),
            Self::Chage => both("/usr/bin/chage"),
            Self::Cvtsudoers => both("/usr/bin/cvtsudoers"),
            Self::Modprobe => both("/sbin/modprobe"),
            Self::AaStatus => names::AA_STATUS,
            Self::AptConfig => names::APT_CONFIG,
            Self::Auditctl => both("/sbin/auditctl"),
            Self::Findmnt => both("/bin/findmnt"),
            Self::Timedatectl => both("/usr/bin/timedatectl"),
            Self::Dpkg => names::DPKG,
            Self::Ionice => both("/usr/bin/ionice"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_paths_are_absolute_and_end_in_the_name() {
        for program in Program::ALL {
            let paths = program.path();
            for path in [Some(paths.debian), paths.red_hat].into_iter().flatten() {
                assert!(path.starts_with('/'), "{program:?}");
                assert!(!path.contains("//") && !path.ends_with('/'), "{program:?}");
                assert_eq!(path.rsplit('/').next(), Some(program.name()), "{program:?}");
            }
        }
    }

    /// The fault: a fact reads a folder or a file whose closed form the reader does not know, or the
    /// reader gives out a file that no fact reads.
    #[test]
    fn the_reader_knows_the_closed_files_of_the_facts() {
        let debian = Some(Family::Debian);
        let reader_gives = |path: &str| super::reader_gives(path, debian);
        let meta_id = |folders: &[(&'static str, ByFamily<&str>)], folder: &str| {
            super::meta_id(folders, folder, debian)
        };
        for file in CONFIG_FILES {
            for folder in file.drop_ins {
                let known = !hidden_from_reader(folder);
                assert_eq!(meta_id(&META_FOLDERS, folder).is_some(), known, "{folder}");
                assert_eq!(reader_gives(&format!("{folder}/a.conf")), known);
                assert!(!reader_gives(&format!("{folder}/a.conf.bak")), "{folder}");
            }
        }
        // The folders of `sysctl_persisted`, without the one below `/run`.
        for folder in
            ["/etc", "/usr/local/lib", "/usr/lib", "/lib"].map(|f| f.to_string() + "/sysctl.d")
        {
            assert!(meta_id(&META_FOLDERS, &folder).is_some(), "{folder}");
            assert!(reader_gives(&format!("{folder}/99-a.conf")), "{folder}");
            assert!(!reader_gives(&format!("{folder}/README")), "{folder}");
        }
        for id in ["audit_conf", "audit_logs", "ssl_private", "sudoers_d"] {
            for pattern in patterns_of(id, debian)
                .unwrap()
                .iter()
                .filter(|p| p.contains('*'))
            {
                let (folder, _) = pattern.rsplit_once('/').unwrap();
                assert!(meta_id(&META_FOLDERS, folder).is_some(), "{pattern}");
            }
        }
        for (id, folder) in META_FOLDERS {
            let folder = folder.debian;
            let found = (
                meta_folder(&META_FOLDERS, id, debian),
                meta_id(&META_FOLDERS, folder),
            );
            assert_eq!(found, (Some(folder), Some(id)));
            assert!(!folder.starts_with("/run") && folder != "/etc/ssh");
        }
        // The names of one family are closed to the reader of the other, and to one that does not know
        // its family.
        for (path, families) in [
            ("/etc/bash.bashrc", [true, false, false]),
            ("/etc/chrony/chrony.conf", [true, false, false]),
            ("/etc/chrony/conf.d/a.conf", [true, false, false]),
            ("/etc/apt/sources.list", [true, false, false]),
            ("/etc/bashrc", [false, true, false]),
            ("/etc/chrony.conf", [false, true, false]),
            ("/etc/aide.conf", [false, true, false]),
            ("/etc/sudoers", [true, true, true]),
        ] {
            let given = [debian, Some(Family::RedHat), None].map(|f| super::reader_gives(path, f));
            assert_eq!(given, families, "{path}");
        }
        for path in [
            "/etc/shadow",
            "/etc/sudoers.d/a.b",
            "/etc/sudoers.d/ops+deploy",
            "/etc/rsyslog.d/20-x.conf",
            "/etc/chrony/sources.d/a.sources",
            "/etc/aide/aide.conf.d/31_aide_x-y",
            "/etc/audit/plugins.d/au-remote.conf",
            "/etc/audit/plugins.d/site",
            "/etc/audit/rules.d/10-a.rules",
            "/etc/apt/sources.list.d/a:b.list",
            "/etc/environment",
            "/etc/shells",
            "/etc/bash_completion",
            "/etc/bash_completion.d/git-prompt",
            "/usr/lib/pam.d/login",
            "/etc/sysctl.conf",
            "/etc/motd",
            "/root/.bashrc",
        ] {
            assert!(reader_gives(path), "{path}");
        }
        for path in [
            "",
            "shadow",
            "/etc/gshadow",
            "/etc/shadow-",
            "/etc/shadow/",
            "/etc//shadow",
            "/etc/security/opasswd",
            "/etc/chrony/chrony.keys",
            "/etc/chrony/conf.d/chrony.keys",
            "/etc/apt/auth.conf",
            "/etc/apt/sources.list.d/a.gpg",
            "/etc/apt/apt.conf",
            "/etc/modprobe.d/a.conf",
            "/boot/grub/grub.cfg",
            "/etc/ssh/ssh_config",
            "/etc/ssh/ssh_host_rsa_key",
            "/etc/ssl/private/a.key",
            "/etc/sudoers.d/..",
            "/etc/sudoers.d/.a",
            "/etc/sudoers.d/a b.c",
            "/etc/sudoers.d/../shadow",
            "/etc/aide/aide.conf.d/a.b",
            "/etc/audit/plugins.d/a.conf.bak",
            "/etc/audit/plugins.d/.a",
            "/etc/audit/rules.d/a.rules.bak",
            "/etc/audit/audit.rules",
            "/run/systemd/journald.conf",
            "/run/systemd/journald.conf.d/a.conf",
            "/root/.ssh/authorized_keys",
            "/home/a/.bashrc",
        ] {
            assert!(!reader_gives(path), "{path}");
        }
    }

    /// The kernel answers `auditctl` only for root. The default machines of the range have no
    /// `auditd`, so they do not show a fact of it that is read by the wrong service. The planted and
    /// the clean machines do.
    #[test]
    fn the_kernel_gives_its_audit_state_only_to_root() {
        assert!(needs_root::<&str>(Fact::AuditStatus, &[]));
        assert!(needs_root(Fact::AuditRuleset, &["sudoers"]));
        assert!(!needs_root(Fact::AuditRulesetPersisted, &["sudoers"]));
    }

    /// The programs that a system whose `/usr` is not merged has only outside `/usr`.
    #[test]
    fn programs_of_an_unmerged_system_are_named_outside_usr() {
        assert_eq!(Program::Modprobe.path().debian, "/sbin/modprobe");
        assert_eq!(Program::Systemctl.path().debian, "/bin/systemctl");
        assert_eq!(Program::Ss.path().debian, "/bin/ss");
        assert_eq!(Program::Findmnt.path().debian, "/bin/findmnt");
        assert_eq!(Program::Auditctl.path().debian, "/sbin/auditctl");
    }
}
