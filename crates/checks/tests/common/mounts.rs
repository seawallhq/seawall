//! The checks of `facts_mounts.rs` with their table.

/// The folders of `mounts`: the word of the id, the argument of the two facts, the options with a
/// check, and whether `baseline` has the check of the mount itself. The checks of the options are in
/// both profiles.
pub type MountRow = (&'static str, &'static str, &'static [&'static str], bool);

const ALL: &[&str] = &["nodev", "noexec", "nosuid"];
const NO_NOEXEC: &[&str] = &["nodev", "nosuid"];

pub const MOUNT_FOLDERS: [MountRow; 7] = [
    ("dev-shm", "dev_shm", ALL, true),
    ("home", "home", NO_NOEXEC, false),
    ("tmp", "tmp", ALL, true),
    ("var", "var", NO_NOEXEC, false),
    ("var-log", "var_log", ALL, false),
    ("var-log-audit", "var_log_audit", ALL, false),
    ("var-tmp", "var_tmp", ALL, false),
];

/// The id of each check, with whether `baseline` has it.
pub fn mount_checks() -> Vec<(String, bool)> {
    let of = |(name, _, options, baseline): &MountRow| {
        let options = options.iter().map(|o| (format!("mount-{name}-{o}"), true));
        let separate = (format!("mount-{name}-separate"), *baseline);
        options.chain([separate]).collect::<Vec<_>>()
    };
    MOUNT_FOLDERS.iter().flat_map(of).collect()
}
