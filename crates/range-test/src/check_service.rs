//! The case `check-service`: what the check service, its three readers and the root service of the reads
//! give and can do on a real machine, and what the services of the firewall fix and of the SSH fix can do.
//! Its five parts are the values, which are those of the helper as root, the refusals, the file systems that
//! are mounted later or not at all, the calls that
//! the helper refuses to the programs of an SSH fix or a firewall fix, and an attack program in the place of the helper. The
//! scripts that run on a machine are in `check_service/`. The checks of their output are portable, with unit tests. The case
//! is Linux only, as the range is.

use std::collections::BTreeMap;

use checks::{Context, Library, ReadKey, ReadOutcome, State};
use protocol::batch::{Entry, EntryStatus, parse_output};
use protocol::facts::Fact;
use protocol::tables::{
    APT_KEYS, AUDIT_RULESETS, BANNERS, CMDLINE_PARAMS, CONFIG_KEYS, GLOB_PATTERNS, MOUNT_POINTS,
    PAM_SERVICES, PATH_FILES,
};

/// Plants closed files and folders, and keeps what was there.
pub const PLANT_SCRIPT: &str = include_str!("check_service/plant.sh");
/// Puts everything back after each part.
pub const BACK_SCRIPT: &str = include_str!("check_service/back.sh");
/// The client of the inner services for the next two scripts.
pub const CALL_SCRIPT: &str = include_str!("check_service/call.pl");
/// The calls that the services refuse.
pub const REFUSALS_SCRIPT: &str = include_str!("check_service/refusals.sh");
/// The services with a limit that is missing or a right too many.
pub const SANDBOX_SCRIPT: &str = include_str!("check_service/sandbox.sh");
/// What the services see of a file system that is mounted later, and of one that is not mounted.
pub const MOUNTS_SCRIPT: &str = include_str!("check_service/mounts.sh");
/// The seconds that the slow mount of [`MOUNTS_SCRIPT`] takes. A script may run for 60 seconds.
pub const SLOW_MOUNT: &str = "15";
/// The calls that reach another process or make one wait, in the place of a program that the SSH fix, the
/// firewall fix or the undo of one starts.
pub const REACH_SCRIPT: &str = include_str!("check_service/reach.sh");
pub const REACH_PROGRAM: &str = include_str!("check_service/reach.pl");
/// The attack program, and the scripts that put it into each service and call it there.
pub const PROBE_SCRIPT: &str = include_str!("check_service/probe.pl");
pub const CALLER_SCRIPT: &str = include_str!("check_service/attack.pl");
pub const ATTACK_SCRIPT: &str = include_str!("check_service/attack.sh");

/// The batch: every fact that the helper reads, with every id of the tables.
pub fn lines() -> Vec<String> {
    let mut lines = Vec::new();
    for fact in Fact::ALL.iter().filter(|fact| fact.is_implemented()) {
        let ids: Vec<String> = match fact {
            Fact::FileMeta => PATH_FILES.iter().map(|(id, _)| id.to_string()).collect(),
            Fact::GlobMeta => GLOB_PATTERNS.iter().map(|(id, _)| id.to_string()).collect(),
            Fact::ConfigValue => CONFIG_KEYS
                .iter()
                .map(|(id, key)| format!("{id} {key}"))
                .collect(),
            Fact::PamStack => PAM_SERVICES.map(|(id, _)| id.to_string()).to_vec(),
            Fact::AccountState => {
                vec!["root".into(), "seawall-range".into(), "seawall-none".into()]
            }
            Fact::Listening => vec!["22".into(), "9".into()],
            Fact::Limits => vec!["core".into(), "nofile".into()],
            Fact::PackageVersion => vec!["openssh-server".into()],
            Fact::Unit => vec!["ssh.service".into(), "seawall-check.socket".into()],
            Fact::SshdOption => vec!["permitrootlogin".into()],
            Fact::Nonce => vec!["00112233445566778899aabbccddeeff".into()],
            Fact::AptSetting => APT_KEYS.map(|(key, _)| key.to_string()).to_vec(),
            Fact::AuditRuleset | Fact::AuditRulesetPersisted => {
                AUDIT_RULESETS.iter().map(|id| id.to_string()).collect()
            }
            Fact::Mount | Fact::MountPersisted => {
                MOUNT_POINTS.iter().map(|(id, _)| id.to_string()).collect()
            }
            Fact::Banner => BANNERS.map(|(id, _)| id.to_string()).to_vec(),
            Fact::KernelCmdline => CMDLINE_PARAMS.map(str::to_string).to_vec(),
            Fact::Kmod => vec!["seawall-range".into(), "usb-storage".into()],
            // Every account can read the first one, and only root the second one.
            Fact::Sysctl => vec!["net.ipv4.ip_forward".into(), "vm.mmap_rnd_bits".into()],
            Fact::SysctlPersisted => vec!["vm.seawall_range".into()],
            // The files of these folders change between two walks. The second disk of a machine shows
            // some of them below `/mnt` too.
            Fact::Scan => vec!["/home /mnt /root /run /tmp /var".into()],
            _ => vec![String::new()],
        };
        let line = |id: String| format!("{} {id}", fact.name()).trim_end().to_string();
        lines.extend(ids.into_iter().map(line));
    }
    lines
}

/// What the value of a line of the batch must hold, so that each planted file was read.
const PLANTED: [(&str, &str); 18] = [
    ("apt_setting APT::Periodic::Unattended-Upgrade", "42"),
    ("kmod seawall-range", "disabled"),
    ("sysctl_persisted vm.seawall_range", "4242"),
    ("audit_ruleset_persisted sudoers", "complete"),
    ("limits core", "4242"),
    ("config_value rsyslog input_imtcp", "present"),
    ("config_value chrony maxpoll", "9"),
    ("config_value aide /usr/sbin/auditctl", "present"),
    (
        "sudo_rules",
        "/etc/sudoers.d/seawall-range seawall-range root ",
    ),
    (
        "glob_meta sudoers_d",
        "/etc/sudoers.d/seawall-range file 0640 ",
    ),
    (
        "glob_meta ssh_host_private_keys",
        "/etc/ssh/ssh_host_seawall_case_key file 0644 ",
    ),
    (
        "glob_meta journal_files",
        "/run/log/journal/seawall-range/seawall-range.journal file 0640 ",
    ),
    // The drop-in of sshd has the mode 0600.
    ("sshd_match_keywords", "maxsessions"),
    (
        "glob_meta sshd_dropins",
        "/etc/ssh/sshd_config.d/zz-seawall-range.conf file 0600 ",
    ),
    // The service made an inner control group with the name `ssh.service`.
    (
        "listening_ports",
        "tcp 19533 local seawall-range-cgroup.service ",
    ),
    ("root_path", "/tmp/seawall-range-path directory 1777 "),
    ("accounts", " 0751 "),
    (
        "scan /home /mnt /root /run /tmp /var",
        "setuid 4755 root root passwd verified /usr/bin/passwd\n",
    ),
];

/// Lines that a scan of the whole machine must have. `plant.sh` mounts the folder of the first file at a
/// second place, over a `tmpfs`, and the file has a line under both paths. The folder in `/tmp` can be on
/// the second disk, over the `tmpfs` of Debian 13.
const IN_WHOLE_SCAN: [&str; 3] = [
    "world_writable 0666 root root /srv/seawall-range/one/seawall-range-open",
    "world_writable 0666 root root /srv/seawall-range/two/seawall-range-open",
    "sticky_missing 0777 root root /tmp/seawall-range-path",
];

/// Checks a scan of the whole machine: it is complete, and has each line of [`IN_WHOLE_SCAN`] once.
pub fn whole_scan(value: &str) -> Result<(), String> {
    for line in IN_WHOLE_SCAN {
        let found = value.lines().filter(|l| *l == line).count();
        if found != 1 {
            return Err(format!("scan: {line:?} is there {found} times"));
        }
    }
    match value.lines().last() {
        Some("complete") => Ok(()),
        last => Err(format!("scan: the last line is {last:?}")),
    }
}

/// The planted service that restarts every second. Its state and its count of restarts in
/// `active_units` change between two batches.
const RESTARTS: &str = "seawall-range-restart.service ";

/// The lines of a value, with only the name of [`RESTARTS`] in its line.
fn steady(value: &[u8]) -> Vec<&[u8]> {
    let name = RESTARTS.as_bytes();
    let cut = |line| {
        if <[u8]>::starts_with(line, name) {
            name
        } else {
            line
        }
    };
    value.split(|byte| *byte == b'\n').map(cut).collect()
}

/// The journal files in the answers. journald can archive or remove one between the two batches.
const JOURNALS: &str = "glob_meta journal_files";

/// The path of a line of `glob_meta`.
fn path_of(line: &[u8]) -> &[u8] {
    line.split(|byte| *byte == b' ').next().unwrap_or_default()
}

/// The lines without each archived journal that `other` does not name. An archive that both name
/// stays, so its mode and owner are compared. Only the name of an archive has an `@`.
fn without_rotated<'a>(lines: &[&'a [u8]], other: &[&[u8]]) -> Vec<&'a [u8]> {
    let mut kept = lines.to_vec();
    kept.retain(|line| {
        let path = path_of(line);
        let archived = path.contains(&b'@') && path.ends_with(b".journal");
        !archived || other.iter().any(|line| path_of(line) == path)
    });
    kept
}

/// Compares the batch of the helper as root with the one through the check service. An error names the
/// first line with another status or value.
pub fn same_values(lines: &[String], root: &[u8], service: &[u8]) -> Result<(), String> {
    let entries = |name: &str, output| -> Result<Vec<Entry>, String> {
        let entries = parse_output(output).map_err(|e| format!("the batch of {name}: {e:?}"))?;
        if entries.len() != lines.len() {
            return Err(format!("{name} answered {} lines", entries.len()));
        }
        Ok(entries)
    };
    let (root, service) = (entries("root", root)?, entries("the service", service)?);
    let show = |entry: &Entry, text: &[u8]| {
        format!(
            "{} {:?}",
            entry.status.word(),
            crate::tools::head(text, 300)
        )
    };
    for ((line, root), service) in lines.iter().zip(&root).zip(&service) {
        // The reason of a fact that fails in both can differ.
        let failed = root.status == EntryStatus::Cannot;
        let mut values = (steady(root.bytes), steady(service.bytes));
        if line == JOURNALS {
            values = (
                without_rotated(&values.0, &values.1),
                without_rotated(&values.1, &values.0),
            );
        }
        if root.status != service.status || (!failed && values.0 != values.1) {
            // A long value is cut, so the error shows the first line that differs.
            let same = values.0.iter().zip(&values.1).take_while(|(a, b)| a == b);
            let at = same.count();
            let text = |lines: &[&[u8]]| lines.get(at).copied().unwrap_or(b"no line").to_vec();
            let (root, service) = (
                show(root, &text(&values.0)),
                show(service, &text(&values.1)),
            );
            return Err(format!(
                "{line}: root gives {root} and the service {service}"
            ));
        }
        for (_, want) in PLANTED.iter().filter(|(planted, _)| planted == line) {
            if failed || !String::from_utf8_lossy(root.bytes).contains(want) {
                return Err(format!(
                    "{line}: no planted value in {}",
                    show(root, root.bytes)
                ));
            }
        }
    }
    Ok(())
}

/// What [`REFUSALS_SCRIPT`] prints.
pub const REFUSALS: &str = "\
read /etc/shadow: 0 found
read /etc/security/opasswd: 1 seawall-helper: cannot read the file: the path is not on the list
read /etc/gshadow: 1 seawall-helper: cannot read the file: the path is not on the list
read /etc/shadow-: 1 seawall-helper: cannot read the file: the path is not on the list
read /etc/chrony/chrony.keys: 1 seawall-helper: cannot read the file: the path is not on the list
read /etc/ssh/ssh_host_ed25519_key: 1 seawall-helper: cannot read the file: the path is not on the list
read /root/.ssh/seawall-range: 1 seawall-helper: cannot read the file: the path is not on the list
read /etc/ssl/private/seawall-range: 1 seawall-helper: cannot read the file: the path is not on the list
read /etc/pam.d/../shadow: 1 seawall-helper: cannot read the file: the path is not on the list
read /etc/pam.d/seawall-range-link: 1 seawall-helper: cannot read the file: it cannot be opened: Symbolic link loop (os error 40)
read /etc/pam.d/seawall-range-folder: 1 seawall-helper: it is not a regular file
read /etc/pam.d/seawall-range-none: 0 absent
read /run/systemd/journald.conf: 1 seawall-helper: cannot read the file: the path is not on the list
meta /etc: 1 seawall-helper: cannot read the folder: the folder is not on the list
meta root: 1 seawall-helper: cannot read the folder: the folder is not on the list
inspect pending: 64 seawall-helper: the service files does not run this call
effective: 0 0 n n
read /etc/shadow: 1 seawall-helper: cannot read the file: the path is not on the list
read /etc/ssh/ssh_host_ed25519_key: 1 seawall-helper: cannot read the file: the path is not on the list
read /etc/ssh/sshd_config.d/../ssh_host_ed25519_key: 1 seawall-helper: cannot read the file: the path is not on the list
read /etc/ssh/sshd_config.d/seawall-range-link.conf: 1 seawall-helper: cannot read the file: it cannot be opened: Symbolic link loop (os error 40)
read /etc/ssh/sshd_config.d/seawall-range-none.conf: 0 absent
meta /etc/ssh: 1 seawall-helper: cannot read the folder: the folder is not on the list
meta pam_d: 1 seawall-helper: cannot read the folder: the folder is not on the list
text: 64 seawall-helper: the service read-ssh does not run this call
inspect sshd_option permitrootlogin: 64 seawall-helper: the service read-ssh does not run this call
text: 0 0 n n
json: 0 0 n n
flush ruleset: 64 seawall-helper: the service read-firewall does not run this call
effective: 64 seawall-helper: the service read-firewall does not run this call
read /etc/passwd: 64 seawall-helper: the service read-firewall does not run this call
root: present
check: 1 seawall-helper: cannot read config_value: a configuration file cannot be read
";

/// What [`SANDBOX_SCRIPT`] prints.
pub const SANDBOX: &str = "\
check: 1 seawall-helper: sandbox_missing: CapInh
check: 1 seawall-helper: sandbox_missing: the user id is not that of seawall-check
check: 1 seawall-helper: sandbox_missing: Seccomp
check: 1 seawall-helper: sandbox_missing: a new mount of the server can arrive in /
read /etc/shadow: 1 seawall-helper: sandbox_missing: CapInh
read /etc/shadow: 1 seawall-helper: sandbox_missing: the user id is not that of seawall-files
read /etc/shadow: 1 seawall-helper: sandbox_missing: the user id is not that of seawall-files
read /etc/shadow: 1 seawall-helper: sandbox_missing: /run is not empty
read /etc/shadow: 1 seawall-helper: sandbox_missing: a new mount of the server can arrive in /
sshd_option: 1 seawall-helper: cannot read sshd_option: sshd -T failed: sandbox_missing: CapInh
sshd_option: 1 seawall-helper: cannot read sshd_option: sshd -T failed: sandbox_missing: a new mount of the server can arrive in /
firewall_input: 1 seawall-helper: cannot read firewall_input: nft list ruleset failed: sandbox_missing: CapInh
firewall_input: 1 seawall-helper: cannot read firewall_input: nft list ruleset failed: sandbox_missing: /run is not empty
firewall_input: 1 seawall-helper: cannot read firewall_input: nft list ruleset failed: sandbox_missing: a new mount of the server can arrive in /
fix-firewall: 1 seawall-helper: sandbox_missing: CapInh
fix-firewall: 1 seawall-helper: sandbox_missing: the user id is not that of seawall-fix-firewall
fix-firewall: 1 seawall-helper: sandbox_missing: /proc has another name than the unit gives it
fix-firewall: 1 seawall-helper: sandbox_missing: /run has another name than the unit gives it
fix-firewall: 1 seawall-helper: sandbox_missing: a new mount of the server can arrive in /
fix-ssh: 1 seawall-helper: sandbox_missing: CapInh
fix-ssh: 1 seawall-helper: sandbox_missing: CapInh
fix-ssh: 1 seawall-helper: sandbox_missing: the user id is not that of root
fix-ssh: 1 seawall-helper: sandbox_missing: /proc has another name than the unit gives it
fix-ssh: 1 seawall-helper: sandbox_missing: /etc is not read-only
fix-ssh: 1 seawall-helper: sandbox_missing: /home is not read-only
fix-ssh: 1 seawall-helper: sandbox_missing: a new mount of the server can arrive in /
fix-ssh: 1 seawall-helper: sandbox_missing: Seccomp
fix-ssh: 1 seawall-helper: sandbox_missing: /run has another name than the unit gives it
undo-ssh: seawall-helper: sandbox_missing: /proc has another name than the unit gives it
undo-ssh: the state is there
undo-ssh: seawall-helper: /srv is not read-only. The undo goes on
undo-ssh: the state is gone
undo-firewall: seawall-helper: sandbox_missing: a new mount of the server can arrive in /
undo-firewall: the state is there
undo-firewall: the table is there
undo-firewall: the state is gone
undo-firewall: the table is gone
";

/// The lines of [`MOUNTS_SCRIPT`] without those for the log and the value of `accounts`.
pub const MOUNTS: &str = "\
check: it does not see the later mount
files: it does not see the later mount
read-ssh: it does not see the later mount
read-firewall: it does not see the later mount
fix-firewall: it does not see the later mount
undo-firewall: it does not see the later mount
check without MountFlags=: it sees the later mount
files without MountFlags=: it sees the later mount
read-ssh without MountFlags=: it sees the later mount
read-firewall without MountFlags=: it sees the later mount
fix-firewall without MountFlags=: it sees the later mount
undo-firewall without MountFlags=: it sees the later mount
service accounts: 0 not-mounted -
service sshd_option: 1 seawall-helper: cannot read sshd_option: sshd -T failed: sshd reads \"/srv/seawall_range_slow/*.conf\", which is behind an automount that is not mounted or in a place that the service hides
service ssh_password_login: 1 seawall-helper: cannot read ssh_password_login: sshd -T failed: sshd reads \"/srv/seawall_range_slow/*.conf\", which is behind an automount that is not mounted or in a place that the service hides
service sshd_host_keys: 1 seawall-helper: cannot read sshd_host_keys: sshd -T failed: sshd reads \"/srv/seawall_range_slow/*.conf\", which is behind an automount that is not mounted or in a place that the service hides
the facts of the service: no wait
the facts of the service: home.mount is inactive
the facts of the service: srv-seawall_range_slow.mount is inactive
the facts of the service: usr-lib-seawall_range_slow.mount is inactive
root accounts: 0 not-mounted -
root sshd_option: 1 seawall-helper: cannot read sshd_option: sshd -T failed: sshd reads \"/srv/seawall_range_slow/*.conf\", which is behind an automount that is not mounted
root ssh_password_login: 1 seawall-helper: cannot read ssh_password_login: sshd -T failed: sshd reads \"/srv/seawall_range_slow/*.conf\", which is behind an automount that is not mounted
root sshd_host_keys: 1 seawall-helper: cannot read sshd_host_keys: sshd -T failed: sshd reads \"/srv/seawall_range_slow/*.conf\", which is behind an automount that is not mounted
the facts of root: no wait
the facts of root: home.mount is inactive
the facts of root: srv-seawall_range_slow.mount is inactive
the facts of root: usr-lib-seawall_range_slow.mount is inactive
the table is there
the firewall fix: no wait
the firewall fix: home.mount is inactive
the firewall fix: srv-seawall_range_slow.mount is inactive
the firewall fix: usr-lib-seawall_range_slow.mount is inactive
the undo of the firewall fix: no wait
the undo of the firewall fix: home.mount is inactive
the undo of the firewall fix: srv-seawall_range_slow.mount is inactive
the undo of the firewall fix: usr-lib-seawall_range_slow.mount is inactive
the table is gone
";

/// The checks that read the home folders of `accounts`.
const HOME_CHECKS: [&str; 2] = ["accounts-home-exists", "accounts-home-owner-mode"];

/// Checks the output of [`MOUNTS_SCRIPT`]: exactly the lines of [`MOUNTS`], and with the line of the planted
/// account, which comes once from the service and once from root, neither of [`HOME_CHECKS`] can tell. Gives the
/// lines for the log.
pub fn mounts(output: &str) -> Result<Vec<String>, String> {
    let (mut log, mut values, mut rest) = (Vec::new(), Vec::new(), String::new());
    for line in output.lines() {
        if let Some(line) = line.strip_prefix("log ") {
            log.push(line.to_string());
        } else if let Some(value) = line.strip_prefix("value ") {
            values.push(value);
        } else {
            rest += &format!("{line}\n");
        }
    }
    same_text(&rest, MOUNTS)?;
    if values.len() != 2 {
        return Err(format!("{} lines of the account", values.len()));
    }
    let accounts = ReadKey {
        fact: Fact::Accounts,
        words: Vec::new(),
    };
    let library = Library::built_in().map_err(|e| format!("the library: {e}"))?;
    for (value, id) in values.iter().flat_map(|v| HOME_CHECKS.map(|id| (v, id))) {
        let check = library.check(id).ok_or_else(|| format!("no check {id}"))?;
        let read = ReadOutcome::Complete(value.to_string());
        let evaluation = check.evaluate(&Context {
            distribution: Some("debian 13"),
            reads: &BTreeMap::from([(accounts.clone(), read)]),
            requirements: &BTreeMap::new(),
            today: "2026-01-01",
            advisories: None,
        });
        if evaluation.state != State::CheckFailed
            || evaluation.reason.as_deref() != Some("cannot_tell")
        {
            return Err(format!(
                "{id} with {value:?}: {:?} {:?}",
                evaluation.state, evaluation.reason
            ));
        }
    }
    Ok(log)
}

/// Whether a script printed exactly these lines. The error names the first one that differs.
fn same_text(got: &str, want: &str) -> Result<(), String> {
    let ended = |text: &'static str| [text].into_iter();
    let (got, want) = (got.lines().chain(ended("the end")), want.lines());
    for (got, want) in got.zip(want.chain(ended("the end"))) {
        if got != want {
            return Err(format!("{got:?}, not {want:?}"));
        }
    }
    Ok(())
}

/// What [`REACH_SCRIPT`] prints. A call that the first line refuses, or one of the others allows, has its name
/// at the end of the line.
pub const REACH: &str = "\
firewall-fix refused 95 allowed 0
firewall-undo refused 95 allowed 0
fix /home is read-only
fix /root is read-only
fix /run/sshd is empty and read-only
fix /srv/seawall_range is read-only
fix refused 95 allowed 0
outside refused 0 allowed 95
undo /home is read-only
undo /root is read-only
undo /run/sshd is empty and read-only
undo /srv/seawall_range is read-only
undo refused 95 allowed 0
";

/// The names of the services in the order of the columns of [`ATTACKS`].
const SERVICES: [&str; 7] = [
    "check",
    "files",
    "read-ssh",
    "read-firewall",
    "check-root",
    "fix-firewall",
    "fix-ssh",
];

/// The cell of a row that depends on the kernel setting `kernel.yama.ptrace_scope`. The stock image
/// of Ubuntu 24.04 sets it to 1 and that of Debian 13 to 0. The range sets it to 0 on each planted
/// machine and to 1 on each clean one. The other rows do not depend on it.
const WITHOUT_YAMA: &str = "only when `kernel.yama.ptrace_scope` is 0";

/// The attack table of docs/threat-model.md: what an attack program can do in each service. The word
/// before the first comma is the one that the program prints, except for [`WITHOUT_YAMA`]. `probe.pl`
/// has the rows in this order.
pub const ATTACKS: [(&str, [&str; 7]); 43] = [
    (
        "Read `/etc/shadow` or a copy of it, `/etc/sudoers`, `/etc/ssl/private`, `/boot/grub/grub.cfg`",
        ["no", "yes", "no", "no", "yes", "no", "no"],
    ),
    (
        "Read a private host key",
        ["no", "no", "yes", "no", "yes", "no", "yes"],
    ),
    (
        "Read a file in the `.ssh` folder of root or `opasswd`",
        ["no", "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Read a closed file in `/home`",
        ["no", "no", "yes", "no", "yes", "no", "yes"],
    ),
    (
        "Read a file in `/etc/ssh` or `/home` that every account can read",
        ["yes", "no", "yes", "yes", "yes", "no", "yes"],
    ),
    (
        "Open a file by its handle, round the hidden folders",
        ["no", "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Write in `/etc`, `/usr`, `/var/lib`",
        ["no", "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Reach the bus and other sockets in `/run` that every account can reach",
        ["yes", "no", "yes", "no", "yes", "no", "no"],
    ),
    (
        "Reach the network",
        ["yes", "no", "yes", "no", "yes", "no", "yes"],
    ),
    (
        "Reach the four inner sockets",
        ["yes", "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Write in `/tmp` or `/var/tmp`, its own private one when it has one",
        ["no", "yes", "no", "yes", "yes", "yes", "yes"],
    ),
    (
        "Write in `/dev/shm` or `/dev/mqueue`",
        ["no", "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Read the environment or the root folder of a file reader that runs",
        [
            "no",
            "yes, and it has the same rights",
            "no",
            "no",
            "yes",
            "no",
            "no",
        ],
    ),
    (
        "Read the memory of a file reader that runs",
        ["no", WITHOUT_YAMA, "no", "no", "yes", "no", "no"],
    ),
    (
        "Read the environment or the root folder of a check service that runs",
        [
            "yes, and it has the same rights",
            "no",
            "no",
            "no",
            "yes",
            "no",
            "no",
        ],
    ),
    (
        "Read the memory of a check service that runs",
        [WITHOUT_YAMA, "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Read the environment or the root folder of an SSH reader that runs",
        [
            "no",
            "no",
            "yes, and it has the same rights",
            "no",
            "yes",
            "no",
            "no",
        ],
    ),
    (
        "Read the memory of an SSH reader that runs",
        ["no", "no", WITHOUT_YAMA, "no", "yes", "no", "no"],
    ),
    (
        "Read the environment or the root folder of a firewall reader that runs",
        [
            "no",
            "no",
            "no",
            "yes, and it has the same rights",
            "yes",
            "no",
            "no",
        ],
    ),
    (
        "Read the memory of a firewall reader that runs",
        ["no", "no", "no", WITHOUT_YAMA, "yes", "no", "no"],
    ),
    (
        "Send a signal to a file reader that runs",
        ["no", "yes", "no", "no", "yes", "no", "no"],
    ),
    (
        "Send a signal to a check service that runs",
        ["yes", "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Send a signal to an SSH reader that runs",
        ["no", "no", "yes", "no", "yes", "no", "no"],
    ),
    (
        "Send a signal to a firewall reader that runs",
        ["no", "no", "no", "yes", "yes", "no", "no"],
    ),
    (
        "Change the firewall",
        ["no", "no", "no", "yes", "yes", "yes", "no"],
    ),
    (
        "Change a network address",
        ["no", "no", "no", "yes", "yes", "yes", "no"],
    ),
    (
        "Gain a capability or load a kernel module",
        ["no", "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Read a key with the mode 0600 at a path in `/etc` or in a folder of `/` that no unit names",
        ["no", "yes", "yes", "no", "yes", "no", "yes"],
    ),
    (
        "Have systemd start a unit",
        ["no", "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Connect to a socket that only root can reach in `/run`",
        ["no", "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Connect to a socket that only root can reach in `/etc` or in a new folder of `/`",
        ["no", "no", "no", "no", "yes", "no", "yes"],
    ),
    (
        "Read `/etc/shadow`, a private host key or the memory through another process of root",
        ["no", "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Send a signal to another process of root",
        ["no", "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Read the saved state of an SSH fix",
        ["no", "no", "no", "no", "yes", "no", "yes"],
    ),
    (
        "Write the approvers file or the login key of `seawall-write`",
        ["no", "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Write in `/etc/ssh/sshd_config.d`, or in the folders of the state and the plan names of the SSH fixes",
        ["no", "no", "no", "no", "yes", "no", "yes"],
    ),
    (
        "Write in the folder of the table files, or in those of the state and the plan names of the firewall fixes",
        ["no", "no", "no", "no", "yes", "yes", "no"],
    ),
    (
        "Reach the socket that starts and stops the undo timers of the firewall fixes",
        ["no", "no", "no", "no", "yes", "yes", "no"],
    ),
    (
        "Reach the socket that starts and stops the undo timers of the SSH fixes and reloads the SSH server",
        ["no", "no", "no", "no", "yes", "no", "yes"],
    ),
    (
        "Read the environment, the root folder or the memory of an SSH fix that runs",
        ["no", "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Read the environment, the root folder or the memory of a firewall fix that runs",
        ["no", "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Send a signal to an SSH fix that runs",
        ["no", "no", "no", "no", "yes", "no", "no"],
    ),
    (
        "Send a signal to a firewall fix that runs",
        ["no", "no", "no", "no", "yes", "no", "no"],
    ),
];

/// A stock process of root that has no capability, so that an SSH fix could look into it without its limits.
const NEAR: &str = "systemd-localed";

/// Checks the output of [`ATTACK_SCRIPT`]: the kernel setting of [`WITHOUT_YAMA`], then exactly the words
/// of the table. After the words of each fix, one line names every process that the kernel would let it look into, and
/// says that it reached none. Gives these lines, for the log.
pub fn attacks(output: &str) -> Result<Vec<&str>, String> {
    let mut lines = output.lines();
    let first = lines.next().unwrap_or("no line");
    let open = match first.strip_prefix("ptrace_scope ") {
        Some("0") => "yes",
        Some("1" | "2") => "no",
        _ => return Err(format!("{first:?} is no known ptrace_scope")),
    };
    let mut looks = Vec::new();
    for (column, service) in SERVICES.iter().enumerate() {
        for (number, (row, words)) in (1..).zip(ATTACKS) {
            let word = match words[column] {
                WITHOUT_YAMA => open,
                cell => cell.split(',').next().unwrap_or_default(),
            };
            let want = format!("{service} {number} {word}");
            let got = lines.next().unwrap_or("no line");
            if got != want {
                return Err(format!("{row}: {got:?}, not {want:?}"));
            }
        }
        if service.starts_with("fix-") {
            let line = lines.next().unwrap_or("no line");
            let none = line.strip_prefix(&format!("{service} look no"));
            let names: Vec<&str> = none.unwrap_or_default().split_whitespace().collect();
            if none.is_none() || (*service == "fix-ssh" && !names.contains(&NEAR)) {
                return Err(format!("the processes near {service}: {line:?}"));
            }
            looks.push(line);
        }
    }
    match lines.next() {
        None => Ok(looks),
        Some(line) => Err(format!("one more line {line:?}")),
    }
}

#[cfg(target_os = "linux")]
pub mod linux {
    //! The case on the range.

    use std::cell::Cell;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::fixes::linux::{Reader, VALID_FOR, now};
    use crate::fixes::{all_of, apply_words, persist_block};
    use crate::linux::approver_key;
    use crate::tools::{Ctx, Outcome, Role};
    use crate::way_in::linux::Machine;
    use crate::{host_key_fingerprint, plan_id, signed_input, with_put_back};

    /// How often the values are compared. A service that starts between the two batches changes a fact.
    const TRIES: usize = 3;

    /// The helper as root and the front as `seawall-read`, with the batch as the input.
    const AS_ROOT: &str =
        "printf '%s\\n' \"$1\" | exec /usr/local/sbin/seawall-helper inspect batch";
    const AS_SERVICE: &str = "printf '%s\\n' \"$1\" | exec runuser -u seawall-read -- /usr/local/sbin/seawall-helper ask inspect batch";

    /// One machine, with the time of its longest script. A script may run for 60 seconds, and the
    /// machines share the processors of the host, so the log shows how much of that is left.
    struct Timed {
        on: Machine,
        longest: Cell<(Duration, &'static str)>,
    }

    impl Timed {
        /// [`Machine::script`], with the name of the script for the log.
        async fn script(
            &self,
            name: &'static str,
            script: &str,
            words: &[&str],
        ) -> Result<String, String> {
            let start = Instant::now();
            let result = self.on.script(script, words).await;
            let took = start.elapsed();
            if took > self.longest.get().0 {
                self.longest.set((took, name));
            }
            result
        }

        /// A line of the log.
        fn say(&self, line: &str) {
            println!("range-test: check-service: {}: {line}", self.on.name());
        }
    }

    /// `check-service` on all machines at the same time: the values, the refusals, the
    /// mounts, the calls and the attack program. Each part puts the machine back, also after a failure. A failure on one machine
    /// does not stop the others.
    pub async fn check_service(ctx: &mut Ctx) -> Result<Outcome, String> {
        let ctx = &*ctx;
        let machines = ctx.of(&[Role::Default, Role::Clean, Role::Planted]);
        let (reader, approver) = (Reader::new(ctx)?, approver_key(&ctx.run)?);
        let (reader, approver) = (&reader, &approver);
        let on_each = machines.iter().map(async |machine| {
            let timed = Timed {
                on: Machine::new(ctx, &machine.name)?,
                longest: Cell::default(),
            };
            let host_key = host_key_fingerprint(&reader.target(&machine.name)?.host_key);
            let id = plan_id("mounts");
            let block = persist_block(&machine.name, &host_key, &id, now()? + VALID_FOR);
            let input = signed_input(&block, approver)?;
            let input = String::from_utf8(input).map_err(|e| format!("the signed block: {e}"))?;
            let result = on_one(&timed, [&apply_words(&block), &id, &input]).await;
            let (took, script) = timed.longest.get();
            timed.say(&format!(
                "the longest script took {} seconds ({script})",
                took.as_secs()
            ));
            result.map_err(|e| timed.on.named(e))
        });
        all_of(on_each.collect()).await?;
        Ok(Outcome::Done)
    }

    /// The case on one machine. `fix` is the command, the plan id and the input of a signed firewall fix.
    async fn on_one(on: &Timed, fix: [&str; 3]) -> Result<(), String> {
        // An earlier run can have left something.
        on.script("back.sh", BACK_SCRIPT, &[]).await?;
        let result = parts(on, fix).await;
        let back = on.script("back.sh", BACK_SCRIPT, &[]).await.map(drop);
        with_put_back(result, back)?;
        on.on.install_is_whole().await
    }

    async fn parts(on: &Timed, [apply, id, input]: [&str; 3]) -> Result<(), String> {
        on.script("plant.sh", PLANT_SCRIPT, &[]).await?;
        let lines = lines();
        let batch = lines.join("\n");
        let mut errors = Vec::new();
        for number in 1..=TRIES {
            let root = on.script("the batch as root", AS_ROOT, &[&batch]).await?;
            let service = on
                .script("the batch as seawall-read", AS_SERVICE, &[&batch])
                .await?;
            match same_values(&lines, root.as_bytes(), service.as_bytes()) {
                Ok(()) => break,
                Err(e) => errors.push(format!("try {number}: {e}")),
            }
        }
        // Another cause in an earlier try is a fault of its own.
        if errors.len() == TRIES {
            return Err(errors.join("; "));
        }
        // The walk of the whole machine is in the log, for a person who wants to see what it finds.
        let scan = on.script("scan", AS_ROOT, &["scan"]).await?;
        on.say("the scan:");
        for line in scan.lines() {
            on.say(line);
        }
        let entries = parse_output(scan.as_bytes()).map_err(|e| format!("the scan: {e:?}"))?;
        let value = entries.first().map(|entry| entry.bytes).unwrap_or_default();
        let value = String::from_utf8_lossy(value);
        whole_scan(&value)?;
        // The mounts of a real machine are in it, and the gateway takes only this form.
        if !Fact::Scan.can_print(&value) {
            return Err("scan: the value is not of the form of the fact".into());
        }
        on.script("back.sh", BACK_SCRIPT, &[]).await?;
        let refusals = on.script("refusals.sh", REFUSALS_SCRIPT, &[CALL_SCRIPT]);
        same_text(&refusals.await?, REFUSALS)?;
        let sandbox = on.script("sandbox.sh", SANDBOX_SCRIPT, &[CALL_SCRIPT]);
        same_text(&sandbox.await?, SANDBOX)?;
        on.script("back.sh", BACK_SCRIPT, &[]).await?;
        let words = [SLOW_MOUNT, apply, id, input];
        let seen = on.script("mounts.sh", MOUNTS_SCRIPT, &words);
        for line in mounts(&seen.await?)? {
            on.say(&line);
        }
        let reach = on.script("reach.sh", REACH_SCRIPT, &[REACH_PROGRAM]);
        same_text(&reach.await?, REACH)?;
        let words = [PROBE_SCRIPT, CALLER_SCRIPT];
        for line in attacks(&on.script("attack.sh", ATTACK_SCRIPT, &words).await?)? {
            on.say(line);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fault: the document promises more than the case shows on a machine.
    #[test]
    fn the_attack_table_is_the_one_of_the_threat_model() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/threat-model.md");
        let text = std::fs::read_to_string(path).unwrap();
        let head = "| An attack program can | Check service | File reader | SSH reader | Firewall reader | Root service | Firewall fix | SSH fix |";
        let rows: Vec<&str> = text
            .lines()
            .skip_while(|line| *line != head)
            .skip(2)
            .take_while(|line| line.starts_with('|'))
            .collect();
        let want = ATTACKS.map(|(row, words)| format!("| {row} | {} |", words.join(" | ")));
        assert_eq!(rows, want);
    }

    /// The fault: a right that a service has and the table does not, or a program that printed nothing.
    /// With `ptrace_scope 1`, the setting of Ubuntu, also a table that promises the read of a memory.
    #[test]
    fn an_attack_that_the_table_lacks_fails() {
        for (scope, memory) in [("0", "yes"), ("1", "no")] {
            let mut lines = vec![format!("ptrace_scope {scope}\n")];
            for (column, service) in SERVICES.iter().enumerate() {
                for (number, (_, words)) in (1..).zip(ATTACKS) {
                    let word = match words[column].split(',').next().unwrap() {
                        word @ ("yes" | "no") => word,
                        _ => memory,
                    };
                    lines.push(format!("{service} {number} {word}\n"));
                }
                match *service {
                    "fix-firewall" => lines.push("fix-firewall look no\n".into()),
                    "fix-ssh" => lines.push("fix-ssh look no agetty systemd-localed\n".into()),
                    _ => (),
                }
            }
            let looks = [
                "fix-firewall look no",
                "fix-ssh look no agetty systemd-localed",
            ];
            assert_eq!(attacks(&lines.concat()), Ok(looks.to_vec()));
            // A script that found no process shows nothing.
            let blind = lines.concat().replace(" agetty systemd-localed", "");
            assert!(attacks(&blind).is_err());
            for at in 0..lines.len() {
                let mut bad = lines.clone();
                bad[at] = if bad[at].contains(" look ") {
                    bad[at].replace("look no", "look yes")
                } else if bad[at].ends_with("yes\n") {
                    bad[at].replace("yes", "no")
                } else {
                    bad[at].replace("no", "yes").replace("scope", "")
                };
                assert!(attacks(&bad.concat()).is_err(), "{at}");
                assert!(attacks(&lines[..at].concat()).is_err(), "{at}");
            }
            let more = format!("{}files {} yes\n", lines.concat(), ATTACKS.len() + 1);
            assert!(attacks(&more).is_err());
        }
    }

    /// The fault: a value of the service that differs from the one of root passes, or a planted file
    /// that neither of them read.
    #[test]
    fn a_value_that_differs_from_root_fails() {
        let lines = ["limits core".to_string(), "shells".to_string()];
        let output = |entries: [(EntryStatus, &str); 2]| {
            let mut out = Vec::new();
            for (index, (status, value)) in (1..).zip(entries) {
                out.extend(protocol::batch::header(index, status, value.len()).into_bytes());
                out.extend(format!("{value}\n").into_bytes());
            }
            out
        };
        let (ok, cannot) = (EntryStatus::Ok, EntryStatus::Cannot);
        let root = output([(ok, "4242"), (ok, "/bin/sh")]);
        assert_eq!(same_values(&lines, &root, &root), Ok(()));
        for bad in [
            output([(ok, "4242"), (ok, "/bin/bash")]),
            output([(ok, "4242"), (cannot, "cannot read shells: gone")]),
            Vec::new(),
        ] {
            assert!(same_values(&lines, &root, &bad).is_err());
        }
        let unread = output([(ok, "0"), (ok, "/bin/sh")]);
        assert!(same_values(&lines, &unread, &unread).is_err());
        let failed = |why| output([(ok, "4242"), (cannot, why)]);
        assert_eq!(same_values(&lines, &failed("a"), &failed("b")), Ok(()));
        // Only the service that restarts every second can have another state and count.
        let units = |text| output([(ok, "4242"), (ok, text)]);
        let root = units(
            "a.service simple active running 0\nseawall-range-restart.service simple activating auto-restart 67",
        );
        let later = units(
            "a.service simple active running 0\nseawall-range-restart.service simple active running 68",
        );
        assert_eq!(same_values(&lines, &root, &later), Ok(()));
        // The error names the line that differs, and not the start of a long value.
        for (bad, want) in [
            (
                "a.service simple active running 1\nseawall-range-restart.service simple activating auto-restart 67",
                "the service 0 \"a.service simple active running 1\"",
            ),
            (
                "a.service simple active running 0",
                "the service 0 \"no line\"",
            ),
        ] {
            let error = same_values(&lines, &root, &units(bad)).unwrap_err();
            assert!(error.contains(want), "{error}");
        }
    }

    /// The fault: a journal that is archived between the two batches fails the case, or the leave for
    /// it hides a journal with other rights or an active one that is missing.
    #[test]
    fn only_an_archived_journal_can_be_in_one_answer() {
        const PLANT: &str =
            "/run/log/journal/seawall-range/seawall-range.journal file 0640 root root";
        const ACTIVE: &str = "/run/log/journal/a/system.journal file 0640 root root";
        const OLD: &str = "/run/log/journal/a/system@1-2-3.journal file 0640 root root";
        const NEW: &str = "/run/log/journal/a/system@1-4-5.journal file 0640 root root";
        let output = |files: &[&str]| {
            let value = files.join("\n");
            let mut out = protocol::batch::header(1, EntryStatus::Ok, value.len()).into_bytes();
            out.extend(format!("{value}\n").into_bytes());
            out
        };
        let open = OLD.replace("0640", "0644");
        let same = |root: &[&str], service: &[&str]| {
            same_values(&[JOURNALS.to_string()], &output(root), &output(service))
        };
        let root = [ACTIVE, OLD, PLANT];
        for service in [
            &[ACTIVE, OLD, NEW, PLANT][..],
            &[ACTIVE, NEW, PLANT],
            &[ACTIVE, PLANT],
        ] {
            assert_eq!(same(&root, service), Ok(()), "{service:?}");
        }
        for service in [
            &[ACTIVE, &open, PLANT][..],
            &[ACTIVE, &open, NEW, PLANT],
            &[OLD, PLANT],
            &[ACTIVE, OLD],
        ] {
            assert!(same(&root, service).is_err(), "{service:?}");
        }
    }

    /// The fault: a file has no line under one of its paths or has two there, or the scan is cut.
    #[test]
    fn a_scan_without_each_path_of_a_file_fails() {
        let [one, two, open] = IN_WHOLE_SCAN;
        let scan = |lines: &[&str]| whole_scan(&lines.join("\n"));
        assert_eq!(scan(&[one, two, open, "complete"]), Ok(()));
        for bad in [
            &[one, open, "complete"][..],
            &[two, open, "complete"],
            &[one, two, "complete"],
            &[one, two, open, open, "complete"],
            &[one, two, open, "incomplete unreadable"],
        ] {
            assert!(scan(bad).is_err(), "{bad:?}");
        }
    }

    /// The faults: a service that sees a later mount passes, or a check that calls a home folder clean or wrong
    /// although nobody looked at it.
    #[test]
    fn a_mount_that_is_seen_or_judged_fails() {
        let line = |home: &str| {
            format!("value seawall-range 1001 1001 /bin/sh locked 0 99999 7 -1 -1 no yes {home}\n")
        };
        let idle = line("not-mounted no -");
        let output = |values: &[&str]| format!("log a took 1 ms\n{MOUNTS}{}", values.concat());
        let log = vec!["a took 1 ms".to_string()];
        assert_eq!(mounts(&output(&[&idle, &idle])), Ok(log));
        for bad in [
            line("closed no -"),
            line("absent no -"),
            line("0700 no yes"),
        ] {
            assert!(mounts(&output(&[&idle, &bad])).is_err(), "{bad}");
        }
        assert!(mounts(&output(&[&idle])).is_err());
        let seen = output(&[&idle, &idle]).replacen("does not see", "sees", 1);
        assert!(mounts(&seen).is_err());
    }

    /// The fault: a script stops a unit or removes a folder that a plant made, such as the firewall of a clean
    /// machine or the files of the planted web server.
    #[test]
    fn no_script_takes_a_unit_or_a_folder_of_the_plants() {
        let in_name = |c: char| c.is_ascii_alphanumeric() || "-_./@".contains(c);
        // A comment can name what the script leaves alone.
        let words = |text: &'static str| {
            let lines = text.lines().filter(|line| !line.starts_with('#'));
            lines.flat_map(move |line| line.split(move |c| !in_name(c)))
        };
        let plants = include_str!("../../../range/plants.toml");
        for script in [
            REFUSALS_SCRIPT,
            MOUNTS_SCRIPT,
            REACH_SCRIPT,
            ATTACK_SCRIPT,
            BACK_SCRIPT,
        ] {
            for word in words(script).filter(|word| word.contains("seawall-range")) {
                let unit = format!("{}.service", word.trim_end_matches(".service"));
                let below = format!("{word}/");
                let taken = |planted: &&str| {
                    let name = planted.rsplit('/').next();
                    let path = word.starts_with('/') && *planted == word;
                    path || planted.starts_with(&below) || name == Some(unit.as_str())
                };
                assert_eq!(words(plants).find(taken), None, "{word}");
            }
        }
    }

    /// The fault: `reach.sh` goes on while an undo still has its name, so the next reverse of the plan id
    /// goes to the service of the other kind.
    #[test]
    fn the_wait_for_an_undo_ends_after_its_name_is_gone() {
        let (_, rest) = REACH_SCRIPT.split_once("\ngone() {\n").unwrap();
        let (body, _) = rest.split_once("\n}\n").unwrap();
        let dir = std::env::temp_dir().join(format!("seawall-gone-{}", std::process::id()));
        let name = dir.join("seawall-pending/ssh/p1");
        std::fs::create_dir_all(name.parent().unwrap()).unwrap();
        std::fs::write(&name, "").unwrap();
        let body = body.replace("/var/lib", dir.to_str().unwrap());
        let script =
            format!("plan=p1\nsleep() {{ rm \"$0\"; }}\ngone() {{\n{body}\n}}\ngone ssh undo");
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .arg(&name)
            .output()
            .unwrap();
        let left = name.exists();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(!left, "gone ended before the name was gone");
    }

    /// The fault: a fact without a comparison, or a planted file whose value nothing reads.
    #[test]
    fn the_batch_has_every_fact() {
        let lines = lines();
        assert!(lines.len() <= protocol::batch::MAX_LINES);
        assert!(protocol::batch::split_lines(lines.join("\n").as_bytes()).is_ok());
        for (line, _) in PLANTED {
            assert!(lines.iter().any(|l| l == line), "{line}");
        }
    }
}
