//! The tables of the first slice that the helper holds.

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
