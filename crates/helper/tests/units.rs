//! Holds the limits of the SSH fix and of the firewall fix to the rights that their recipes name, because
//! the approver reads those. The test reads the unit files in `helper/` as text, on every host. What the limits do on a
//! machine is a case of the test range (`check-service` of `crates/range-test`).

use std::fs;
use std::path::Path;

use helper::kind::Kind;
use protocol::recipe::Recipe;
use protocol::release::Family;
use protocol::steps::StepType;

/// The folders of the saved states and of the names of the waiting plans, which every recipe has beside
/// its [`protocol::recipe::Rights`].
const STATE: [&str; 2] = ["/var/lib/seawall-target", "/var/lib/seawall-pending"];

/// A fix whose service and undo service have limits.
struct Limited {
    kind: Kind,
    step: StepType,
    words: &'static [&'static str],
    /// What the service sees beside the folders that it can write, at a place that is empty without it.
    read: &'static [&'static str],
    /// The other limits, each on a line of its own.
    limits: &'static [&'static str],
}

const FIREWALL: Limited = Limited {
    kind: Kind::Firewall,
    step: StepType::FirewallRestrictPort,
    words: &["22", "10.0.0.1"],
    read: &FIREWALL_READ,
    limits: &FIREWALL_LIMITS,
};

const SSH: Limited = Limited {
    kind: Kind::Ssh,
    step: StepType::SshDisablePasswordLogin,
    words: &[],
    read: &SSH_READ,
    limits: &SSH_LIMITS,
};

/// One more path here is a decision: it must hold no secret and no socket of root.
const FIREWALL_READ: [&str; 23] = [
    // The programs.
    "/usr",
    "-/bin",
    "-/sbin",
    "-/lib",
    "-/lib64",
    "/usr/local/sbin/seawall-helper",
    // What nft and ss read.
    "-/etc/ld.so.cache",
    "-/etc/passwd",
    "-/etc/group",
    "-/etc/nsswitch.conf",
    "-/etc/protocols",
    "-/etc/services",
    "-/etc/iproute2",
    // The signed plan, the locks, the guard and the state.
    "-/etc/seawall-target/approvers",
    "-/etc/seawall-target/.lock",
    "-/etc/ssh/ssh_host_rsa_key.pub",
    "-/etc/ssh/ssh_host_ecdsa_key.pub",
    "-/etc/ssh/ssh_host_ed25519_key.pub",
    "-/run/seawall-target/guard-firewall.sock",
    "-/var/lib/seawall-target/.lock",
    "-/var/lib/seawall-pending",
    // This process and the mounts of the machine.
    "/proc/self",
    "/proc/1/mountinfo",
];

const FIREWALL_LIMITS: [&str; 29] = [
    "User=seawall-fix-firewall",
    "Group=seawall-fix-firewall",
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "MountFlags=private",
    "RootDirectory=/etc/seawall-target/root",
    "PrivateTmp=yes",
    "PrivateDevices=yes",
    "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
    "RestrictNamespaces=yes",
    "RestrictRealtime=yes",
    "LockPersonality=yes",
    "MemoryDenyWriteExecute=yes",
    "ProtectClock=yes",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@known",
    "SystemCallFilter=~open_by_handle_at name_to_handle_at @mount @debug @module @reboot @swap \
     @raw-io @clock @cpu-emulation @obsolete @keyring process_vm_readv process_vm_writev \
     pidfd_getfd kcmp sethostname setdomainname syslog",
    // The groups of the SSH fix, in its order.
    "SystemCallFilter=~kill tkill tgkill rt_sigqueueinfo rt_tgsigqueueinfo pidfd_send_signal",
    "SystemCallFilter=~setpriority sched_setaffinity sched_setscheduler sched_setparam sched_setattr \
     ioprio_set migrate_pages move_pages",
    "SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register",
    "SystemCallFilter=~shmget shmat shmctl shmdt semget semop semtimedop semctl msgget msgsnd \
     msgrcv msgctl",
    "SystemCallFilter=~mq_open mq_unlink mq_timedsend mq_timedreceive mq_notify mq_getsetattr",
    "SystemCallErrorNumber=EPERM",
    "UMask=0077",
    "BindLogSockets=no",
    "MountAPIVFS=no",
    // The empty folders over the rest.
    "TemporaryFileSystem=/run:ro /var:ro /etc:ro /usr/local:ro /proc:ro /sys:ro /root:ro",
    "ReadOnlyPaths=-+/dev/shm -+/dev/mqueue",
    "InaccessiblePaths=-+/dev/pts -+/dev/hugepages",
];

/// The SSH fix sees the real tree, so this names only what the empty folders over `/run`, `/proc` and the
/// saved states leave. The same holds for a new path: no socket of root, and no saved state of another kind.
const SSH_READ: [&str; 5] = [
    "/proc/self",
    "-/run/seawall-target/guard-ssh.sock",
    // The names that /etc/resolv.conf can lead to, for a ListenAddress with a host name.
    "-/run/systemd/resolve/resolv.conf",
    "-/run/systemd/resolve/stub-resolv.conf",
    "-/var/lib/seawall-target/.lock",
];

const SSH_LIMITS: [&str; 28] = [
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    // A mount that comes while the service runs takes writes, so none may arrive.
    "MountFlags=private",
    // The empty folders, and the one that sshd needs.
    "TemporaryFileSystem=/run:ro /run/sshd:ro,mode=0755 /proc:ro /var/lib/seawall-target:ro",
    // ProtectSystem=strict leaves the home folders open.
    "ReadOnlyPaths=-/dev/mqueue -/home -/root /sys",
    // What the SSH reader hides too.
    "InaccessiblePaths=-/etc/shadow -/etc/shadow- -/etc/gshadow -/etc/gshadow- \
     -/var/backups/shadow.bak -/var/backups/gshadow.bak",
    "InaccessiblePaths=-/etc/security/opasswd -/etc/sudoers -/etc/sudoers.d -/etc/ssl/private \
     -/root/.ssh -/boot/grub/grub.cfg",
    "InaccessiblePaths=-/etc/pki/tls/private -/boot/grub2/grub.cfg -/boot/grub2/user.cfg",
    // The folder of the firewall fix, and what PrivateDevices= leaves of the machine.
    "InaccessiblePaths=-/etc/seawall-target/nftables -/dev/shm -/dev/pts -/dev/hugepages",
    "PrivateTmp=yes",
    "PrivateDevices=yes",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
    "RestrictNamespaces=yes",
    "RestrictRealtime=yes",
    "LockPersonality=yes",
    "MemoryDenyWriteExecute=yes",
    "ProtectClock=yes",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@known",
    "SystemCallFilter=~open_by_handle_at name_to_handle_at @mount @debug @module @reboot @swap \
     @raw-io @clock @cpu-emulation @obsolete @keyring process_vm_readv process_vm_writev \
     pidfd_getfd kcmp sethostname setdomainname syslog",
    // The calls that reach another process of root: signals, then shared memory and queues.
    "SystemCallFilter=~kill tkill tgkill rt_sigqueueinfo rt_tgsigqueueinfo pidfd_send_signal",
    // Calls that slow another process of root down, and rings, whose work passes no filter.
    "SystemCallFilter=~setpriority sched_setaffinity sched_setscheduler sched_setparam sched_setattr \
     ioprio_set migrate_pages move_pages",
    "SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register",
    "SystemCallFilter=~shmget shmat shmctl shmdt semget semop semtimedop semctl msgget msgsnd \
     msgrcv msgctl",
    "SystemCallFilter=~mq_open mq_unlink mq_timedsend mq_timedreceive mq_notify mq_getsetattr",
    "SystemCallErrorNumber=EPERM",
    "UMask=0077",
    "BindLogSockets=no",
];

/// The lines of a fix that say how it runs. Only a run that hangs has an end here: the undo has none,
/// because nothing starts it again.
fn runs(kind: Kind) -> Vec<String> {
    let kind = kind.folder();
    let mut lines = vec![format!(
        "ExecStart=/usr/local/sbin/seawall-helper serve fix-{kind}"
    )];
    lines.extend(
        [
            "StandardInput=socket",
            "StandardOutput=journal",
            "StandardError=journal",
            "RuntimeMaxSec=300",
        ]
        .map(str::to_string),
    );
    lines
}

fn undoes(kind: Kind) -> Vec<String> {
    let kind = kind.folder();
    let mut lines = vec![format!(
        "ExecStart=/usr/local/sbin/seawall-helper undo {kind} %i"
    )];
    lines.extend(
        [
            "StandardInput=null",
            "StandardOutput=journal",
            "StandardError=journal",
        ]
        .map(str::to_string),
    );
    lines
}

fn unit(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../helper")
        .join(name);
    fs::read_to_string(path).expect("a unit file")
}

/// The settings of the section `[Service]`, with one entry for each path of a bind. Sorted.
fn settings(unit: &str) -> Vec<String> {
    let (_, service) = unit.split_once("[Service]\n").expect("a service");
    let mut found = Vec::new();
    for line in service.lines() {
        match line.split_once('=') {
            Some((name @ ("BindPaths" | "BindReadOnlyPaths"), paths)) => {
                found.extend(paths.split(' ').map(|path| format!("{name}={path}")));
            }
            _ => found.push(line.to_string()),
        }
    }
    found.retain(|line| !line.is_empty() && !line.starts_with('#'));
    found.sort();
    found
}

/// The settings that the recipe of the fix and the lists above give, with the lines of `run`.
fn wanted(fix: &Limited, run: Vec<String>) -> Vec<String> {
    let recipe = Recipe::new(fix.step, fix.words, "p1", Family::Debian);
    let rights = recipe.expect("a recipe").rights;
    let capabilities = rights.capabilities.join(" ");
    let mut want = run;
    want.push(format!("CapabilityBoundingSet={capabilities}"));
    want.push(format!("AmbientCapabilities={capabilities}"));
    let own = fix.kind.folder();
    want.extend(
        rights
            .folders
            .iter()
            .map(|path| format!("BindPaths=-{path}")),
    );
    want.extend(STATE.map(|path| format!("BindPaths=-{path}/{own}")));
    want.extend(
        fix.read
            .iter()
            .map(|path| format!("BindReadOnlyPaths={path}")),
    );
    want.extend(fix.limits.iter().map(|line| line.to_string()));
    want.sort();
    want
}

/// Compares the two units of a fix with its recipe, and then units with one change more. `added` are lines
/// at the end, also ones that systemd adds to what stands before them. `changed` are replaced texts.
fn holds(limited: &Limited, added: &[&str], changed: &[(&str, &str)]) {
    let name = limited.kind.folder();
    let fix = unit(&format!("seawall-fix-{name}@.service"));
    let undo = unit(&format!("seawall-undo-{name}@.service"));
    let want = wanted(limited, runs(limited.kind));
    let undo_want = wanted(limited, undoes(limited.kind));
    assert_eq!(settings(&fix), want);
    assert_eq!(settings(&undo), undo_want);

    for line in added {
        assert_ne!(settings(&format!("{fix}{line}\n")), want, "{line}");
    }
    let (head, service) = fix.split_once("[Service]\n").expect("a service");
    for (from, to) in changed {
        assert!(service.contains(from), "{from}");
        let service = service.replacen(from, to, 1);
        let text = format!("{head}[Service]\n{service}");
        assert_ne!(settings(&text), want, "{from}");
    }
    let ends = format!("{undo}RuntimeMaxSec=300\n");
    assert_ne!(settings(&ends), undo_want);
}

/// The faults: the service of the fix, or the one of its undo, has a right that the recipe does not
/// name, or lost a limit. Or the undo has an end, and a change that nobody confirmed stays.
#[test]
fn the_firewall_fix_has_the_rights_of_its_recipe() {
    holds(
        &FIREWALL,
        &[
            "CapabilityBoundingSet=CAP_DAC_READ_SEARCH",
            "AmbientCapabilities=",
            "User=root",
            "ReadWritePaths=/etc",
            "BindPaths=/etc/seawall-target",
            "BindReadOnlyPaths=/etc/shadow",
            "BindReadOnlyPaths=/run",
            "SystemCallFilter=ptrace",
            "TemporaryFileSystem=",
        ],
        &[
            ("=CAP_NET_ADMIN", "=CAP_NET_ADMIN CAP_SYS_ADMIN"),
            ("RootDirectory=/etc/seawall-target/root\n", ""),
            ("User=seawall-fix-firewall\n", ""),
            ("ExecStart=", "ExecStart=+"),
            ("NoNewPrivileges=yes\n", ""),
            ("MountAPIVFS=no", "MountAPIVFS=yes"),
            (" process_vm_writev", ""),
            (" pidfd_send_signal", ""),
            ("nftables\n", "nftables /etc/seawall-target/login\n"),
            ("/proc/1/mountinfo", "/proc"),
        ],
    );
}

/// Whether the filter of a unit lets through only calls that systemd knows, less the refused ones. The
/// first line decides what happens to a call that no line names. After a line with `~`, `@known` opens
/// again every call that the line refuses, and a later line without `~` opens the calls that it names.
fn knows_every_call(unit: &str) -> bool {
    let mut lines = unit
        .lines()
        .filter_map(|line| line.strip_prefix("SystemCallFilter="));
    lines.next() == Some("@known") && lines.all(|calls| calls.starts_with('~'))
}

/// The faults: a call that only a newer kernel has passes the filter of the SSH fix, of the firewall fix
/// or of an undo, or a line opens a call again that another one refuses.
#[test]
fn each_fix_with_limits_refuses_a_call_that_systemd_does_not_know() {
    const KNOWN: &str = "SystemCallFilter=@known\n";
    for name in [
        "seawall-fix-ssh@.service",
        "seawall-undo-ssh@.service",
        "seawall-fix-firewall@.service",
        "seawall-undo-firewall@.service",
    ] {
        let text = unit(name);
        assert!(knows_every_call(&text), "{name}");
        let without = text.replacen(KNOWN, "", 1);
        assert_ne!(without, text, "{name}");
        assert!(!knows_every_call(&without), "{name}");
        assert!(!knows_every_call(&format!("{without}{KNOWN}")), "{name}");
        for line in [KNOWN, "SystemCallFilter=kill\n", "SystemCallFilter=\n"] {
            assert!(!knows_every_call(&format!("{text}{line}")), "{name} {line}");
        }
    }
}

/// The fault: a mount that the server makes later arrives in a service of the reads. The lists above have the
/// line for the fixes.
#[test]
fn no_later_mount_arrives_in_a_service_of_the_reads() {
    for name in ["check", "files", "read-ssh", "read-firewall"] {
        let settings = settings(&unit(&format!("seawall-{name}@.service")));
        let flags = settings
            .iter()
            .filter(|line| line.starts_with("MountFlags="));
        assert_eq!(flags.collect::<Vec<_>>(), ["MountFlags=private"], "{name}");
    }
}

/// The same faults in the units of the SSH fix, whose user id opens every file of root that no line
/// closes.
#[test]
fn the_ssh_fix_has_the_rights_of_its_recipe() {
    holds(
        &SSH,
        &[
            "CapabilityBoundingSet=CAP_DAC_OVERRIDE",
            "AmbientCapabilities=",
            "ReadWritePaths=/etc",
            "BindPaths=/var/lib/seawall-target",
            "BindReadOnlyPaths=/run/systemd",
            "InaccessiblePaths=",
            "SystemCallFilter=kill",
            "TemporaryFileSystem=",
        ],
        &[
            ("=CAP_BLOCK_SUSPEND", "="),
            ("ExecStart=", "ExecStart=+"),
            ("NoNewPrivileges=yes\n", ""),
            (" AF_INET6", " AF_INET6 AF_NETLINK"),
            (" /proc:ro", ""),
            (" /run/sshd:ro,mode=0755", ""),
            ("/proc/self", "/proc"),
            (" -/dev/pts", ""),
            ("MountFlags=private\n", ""),
            (" -/home", ""),
            (" -/root ", " "),
            (" pidfd_send_signal", ""),
        ],
    );
}
