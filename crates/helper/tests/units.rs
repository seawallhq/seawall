//! Holds the limits of the firewall fix to the rights that its recipe names, because the approver reads
//! those. The test reads the unit files in `helper/` as text, on every host. What the limits do on a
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

/// What the service can read, beside the folders that it can write. One more path here is a decision: it
/// must hold no secret and no socket of root.
const READ: [&str; 23] = [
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

/// The other limits, each on a line of its own.
const LIMITS: [&str; 23] = [
    "User=seawall-fix-firewall",
    "Group=seawall-fix-firewall",
    "AmbientCapabilities=CAP_NET_ADMIN",
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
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
    "SystemCallFilter=~open_by_handle_at name_to_handle_at @mount @debug @module @reboot @swap \
     @raw-io @clock @cpu-emulation @obsolete @keyring process_vm_readv process_vm_writev \
     pidfd_getfd kcmp sethostname setdomainname syslog",
    "SystemCallErrorNumber=EPERM",
    "UMask=0077",
    "BindLogSockets=no",
    "MountAPIVFS=no",
    // The empty folders over the rest.
    "TemporaryFileSystem=/run:ro /var:ro /etc:ro /usr/local:ro /proc:ro /sys:ro /root:ro",
    "ReadOnlyPaths=-+/dev/shm -+/dev/mqueue",
    "InaccessiblePaths=-+/dev/pts -+/dev/hugepages",
];

/// The lines of the fix that say how it runs. Only a run that hangs has an end here: the undo has none,
/// because nothing starts it again.
const FIX: [&str; 5] = [
    "ExecStart=/usr/local/sbin/seawall-helper serve fix-firewall",
    "StandardInput=socket",
    "StandardOutput=journal",
    "StandardError=journal",
    "RuntimeMaxSec=300",
];

const UNDO: [&str; 4] = [
    "ExecStart=/usr/local/sbin/seawall-helper undo firewall %i",
    "StandardInput=null",
    "StandardOutput=journal",
    "StandardError=journal",
];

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

/// The settings that the recipe of the firewall fix and the lists above give, with the lines of `run`.
fn wanted(run: &[&str]) -> Vec<String> {
    let recipe = Recipe::new(
        StepType::FirewallRestrictPort,
        &["22", "10.0.0.1"],
        "p1",
        Family::Debian,
    );
    let rights = recipe.expect("a recipe").rights;
    let mut want = vec![format!(
        "CapabilityBoundingSet={}",
        rights.capabilities.join(" ")
    )];
    want.extend(
        rights
            .folders
            .iter()
            .map(|path| format!("BindPaths=-{path}")),
    );
    let own = Kind::Firewall.folder();
    want.extend(STATE.map(|path| format!("BindPaths=-{path}/{own}")));
    want.extend(READ.map(|path| format!("BindReadOnlyPaths={path}")));
    want.extend(LIMITS.iter().chain(run).map(|line| line.to_string()));
    want.sort();
    want
}

/// The faults: the service of the fix, or the one of its undo, has a right that the recipe does not
/// name, or lost a limit. Or the undo has an end, and a change that nobody confirmed stays.
#[test]
fn the_firewall_fix_has_the_rights_of_its_recipe() {
    let fix = unit("seawall-fix-firewall@.service");
    let undo = unit("seawall-undo-firewall@.service");
    assert_eq!(settings(&fix), wanted(&FIX));
    assert_eq!(settings(&undo), wanted(&UNDO));

    // Each change of a limit is seen, also one that systemd adds to what stands before it.
    let refused = |text: &str| assert_ne!(settings(text), wanted(&FIX), "{text}");
    for line in [
        "CapabilityBoundingSet=CAP_DAC_READ_SEARCH",
        "AmbientCapabilities=",
        "User=root",
        "ReadWritePaths=/etc",
        "BindPaths=/etc/seawall-target",
        "BindReadOnlyPaths=/etc/shadow",
        "BindReadOnlyPaths=/run",
        "SystemCallFilter=ptrace",
        "TemporaryFileSystem=",
    ] {
        refused(&format!("{fix}{line}\n"));
    }
    for (from, to) in [
        ("=CAP_NET_ADMIN", "=CAP_NET_ADMIN CAP_SYS_ADMIN"),
        ("RootDirectory=/etc/seawall-target/root\n", ""),
        ("User=seawall-fix-firewall\n", ""),
        ("ExecStart=", "ExecStart=+"),
        ("NoNewPrivileges=yes\n", ""),
        ("MountAPIVFS=no", "MountAPIVFS=yes"),
        (" process_vm_writev", ""),
        ("nftables\n", "nftables /etc/seawall-target/login\n"),
        ("/proc/1/mountinfo", "/proc"),
    ] {
        let (head, service) = fix.split_once("[Service]\n").expect("a service");
        assert!(service.contains(from), "{from}");
        refused(&format!(
            "{head}[Service]\n{}",
            service.replacen(from, to, 1)
        ));
    }
    let ends = format!("{undo}RuntimeMaxSec=300\n");
    assert_ne!(settings(&ends), wanted(&UNDO));
}
